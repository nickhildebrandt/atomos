// SPDX-License-Identifier: Apache-2.0

//! New documents of image pages, written to PDF/A-2b's rules and claiming
//! no conformance before veraPDF has passed them: each read back by the one
//! reader of PDF -- the JPEG as it was given, the samples and their alpha
//! as they were given, the page's size in points from its pixels and its
//! resolution, the metadata and the document information in step, the
//! output intent sRGB's profile -- and each refusal of what PDF/A-2 does
//! not allow.

mod common;

use std::sync::Arc;

use atomos_colour::{Kind, Profile};
use atomos_pdf_syntax::Bytes;
use atomos_pdf_syntax::document::Document;
use atomos_pdf_syntax::filter::ImageFilter;
use atomos_pdf_syntax::object::{DateTime, ObjectIdentifier};
use atomos_pdf_write::clean::{Uncopied, Whole};
use atomos_pdf_write::image::{
    Colour, Image, ImageDocument, Information, PRODUCER, Page, Turn, Unencoded, Unwritten, write,
};
use atomos_pdf_write::object::{Dictionary, Indirect, Object, Reference, read_indirect};
use atomos_pdf_write::reopen::{Reopen, Unopened};
use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

use common::files::REOPEN;

/// Bytes the writer takes for a JPEG: it reads none, and passes them on.
const JPEG: &[u8] = b"\xff\xd8\xff\xe0\0\x10JFIF\0\x01\x01\0\0\x01\0\x01\0\0\xff\xd9";

/// A date in Berlin's winter: an hour east of UTC.
const BERLIN: DateTime = DateTime {
    year: 2026,
    month: 12,
    day: 21,
    hour: 9,
    minute: 5,
    second: 7,
    utc_offset_hour: 1,
    utc_offset_minute: 0,
};

/// The document information the tests write, without a title.
fn information() -> Information {
    Information {
        title: None,
        creator: "atomos Document Scanner".to_owned(),
        created: BERLIN,
    }
}

/// A page of `image` at `resolution`, turned `turn`.
fn page(image: Image, resolution: u32, turn: Turn) -> Page {
    Page {
        image,
        resolution,
        turn,
    }
}

/// [`JPEG`] as an image of `width` by `height` RGB pixels.
fn jpeg(width: u32, height: u32) -> Image {
    Image::jpeg(Arc::from(JPEG), width, height, Colour::Rgb)
}

/// `pages` written with `information`, proven by a fresh read.
fn made(pages: Vec<Page>, information: Information) -> Whole {
    write(&ImageDocument { pages, information }, &REOPEN).expect("the document is written")
}

/// `pages` written, or why not.
fn attempt(pages: Vec<Page>, information: Information) -> Result<Whole, Unwritten> {
    write(&ImageDocument { pages, information }, &REOPEN)
}

/// Object `number` of `document`.
fn object(document: &Document, number: u32) -> Indirect {
    read_indirect(document.cross_reference(), Reference::new(number)).expect("an object")
}

/// The dictionary of object `number` of `document`, or its stream's.
fn dictionary(document: &Document, number: u32) -> Dictionary {
    object(document, number)
        .dictionary()
        .expect("a dictionary")
        .clone()
}

/// The dictionary at `key` of `dictionary`, a direct one.
fn inner(dictionary: &Dictionary, key: &[u8]) -> Dictionary {
    dictionary
        .get(key)
        .and_then(Object::as_dictionary)
        .expect("a dictionary")
        .clone()
}

/// The number of the reference at `key` of `dictionary`.
fn number(dictionary: &Dictionary, key: &[u8]) -> u32 {
    dictionary.reference(key).expect("a reference").number
}

/// The bytes of the string at `key` of `dictionary`.
fn string(dictionary: &Dictionary, key: &[u8]) -> Vec<u8> {
    match dictionary.get(key) {
        Some(Object::String(string)) => string.as_bytes().to_vec(),
        other => panic!("no string at {}: {other:?}", String::from_utf8_lossy(key)),
    }
}

/// The name at `key` of `dictionary`, as text.
fn name(dictionary: &Dictionary, key: &[u8]) -> String {
    String::from_utf8_lossy(dictionary.name(key).expect("a name").as_bytes()).into_owned()
}

/// The data of stream `number` of `document`, decoded by the one reader:
/// an image filter's left as it is, with the filter it waits for.
fn decoded(document: &Document, number: u32) -> (Vec<u8>, Option<ImageFilter>) {
    let stream = document
        .cross_reference()
        .get::<atomos_pdf_syntax::object::Stream<'_>>(ObjectIdentifier::new(number, 0))
        .expect("a stream");
    let decoded = stream.decode(document.context(), None);
    assert!(decoded.is_complete() || decoded.pending_image().is_some());
    let pending = decoded.pending_image();
    (decoded.into_bytes(), pending)
}

/// The page dictionary of page `index` (from nought) of `document`, by the
/// page tree, and its number.
fn page_of(document: &Document, index: usize) -> (u32, Dictionary) {
    let catalogue = dictionary(document, document.cross_reference().catalogue().number);
    let tree = dictionary(document, number(&catalogue, b"Pages"));
    let Some(Object::Array(kids)) = tree.get(b"Kids") else {
        panic!("no kids: {tree:?}");
    };
    let Some(Object::Reference(kid)) = kids.get(index) else {
        panic!("no page {index}: {kids:?}");
    };
    (kid.number, dictionary(document, kid.number))
}

/// The number of the image the page `page` draws as `/Im0`.
fn image_of(page: &Dictionary) -> u32 {
    number(&inner(&inner(page, b"Resources"), b"XObject"), b"Im0")
}

/// The numbers of the page's `/MediaBox`.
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

/// Verifies: REQ-PDF-234. Technique: example. Oracle: the JPEG's bytes as
/// the test gave them, found unchanged as the image stream's data by the
/// one reader, which leaves it for a JPEG decoder (`DCTDecode`); the page's
/// quarter turn its `/Rotate` (ISO 32000-1 section 7.7.3.3).
#[test]
fn a_jpeg_is_written_byte_for_byte_and_the_page_s_turn_is_its_rotate() {
    let turns = [Turn::Upright, Turn::Right, Turn::Half, Turn::Left];
    let pages = turns.map(|turn| page(jpeg(16, 8), 72, turn)).to_vec();
    let whole = made(pages, information());
    assert_eq!(whole.document.page_count(), 4);
    for (index, degrees) in [0, 90, 180, 270].into_iter().enumerate() {
        let (_, page) = page_of(&whole.document, index);
        assert_eq!(page.get(b"Rotate"), Some(&Object::Integer(degrees)));
        let image = image_of(&page);
        let Indirect::Stream(stream) = object(&whole.document, image) else {
            panic!("the image is a stream");
        };
        assert_eq!(stream.data(), JPEG, "the JPEG as given");
        let image = stream.dictionary();
        assert_eq!(
            (
                name(image, b"Filter"),
                name(image, b"ColorSpace"),
                image.get(b"Width"),
                image.get(b"Height"),
                image.get(b"BitsPerComponent"),
                image.get(b"SMask"),
            ),
            (
                "DCTDecode".to_owned(),
                "DeviceRGB".to_owned(),
                Some(&Object::Integer(16)),
                Some(&Object::Integer(8)),
                Some(&Object::Integer(8)),
                None,
            )
        );
        let (data, pending) = decoded(&whole.document, image_of(&page));
        assert_eq!((data.as_slice(), pending), (JPEG, Some(ImageFilter::Dct)));
    }
    let grey = Image::jpeg(Arc::from(JPEG), 16, 8, Colour::Grey);
    assert_eq!(grey.encoded_bytes(), JPEG.len());
    let whole = made(vec![page(grey, 72, Turn::Upright)], information());
    let (number, _) = page_of(&whole.document, 0);
    let image = dictionary(
        &whole.document,
        image_of(&dictionary(&whole.document, number)),
    );
    assert_eq!(name(&image, b"ColorSpace"), "DeviceGray");
}

/// Verifies: REQ-PDF-234. Technique: example, both colours with and
/// without alpha. Oracle: the samples and the alpha plane as the test gave
/// them, the image's and its soft mask's streams decoded by the one reader
/// (`FlateDecode`); the soft mask a grey image of the same size (ISO
/// 32000-1 section 11.6.5.3).
#[test]
fn samples_and_their_alpha_read_back_as_they_were_given() {
    let (width, height) = (6_u32, 5_u32);
    let plane = |channels: u32| -> Vec<u8> {
        (0..width * height * channels)
            .map(|sample| u8::try_from(sample * 7 % 256).expect("a byte"))
            .collect()
    };
    let alpha: Vec<u8> = plane(1).iter().map(|sample| 255 - sample).collect();
    for (colour, channels, space) in [
        (Colour::Grey, 1, "DeviceGray"),
        (Colour::Rgb, 3, "DeviceRGB"),
    ] {
        let samples = plane(channels);
        let translucent =
            Image::samples(width, height, colour, &samples, Some(&alpha)).expect("an image");
        let opaque = Image::samples(width, height, colour, &samples, None).expect("an image");
        assert!(
            translucent.encoded_bytes() > opaque.encoded_bytes(),
            "the mask counts"
        );
        let whole = made(
            vec![
                page(translucent, 2, Turn::Upright),
                page(opaque, 2, Turn::Upright),
            ],
            information(),
        );
        let (number, first) = page_of(&whole.document, 0);
        let image = image_of(&first);
        let drawn = dictionary(&whole.document, image);
        assert_eq!(name(&drawn, b"Filter"), "FlateDecode");
        assert_eq!(name(&drawn, b"ColorSpace"), space);
        assert_eq!(decoded(&whole.document, image), (samples.clone(), None));
        let mask = drawn.reference(b"SMask").expect("a soft mask").number;
        let masked = dictionary(&whole.document, mask);
        assert_eq!(
            (
                name(&masked, b"Subtype"),
                name(&masked, b"ColorSpace"),
                masked.get(b"Width"),
                masked.get(b"Height"),
                masked.get(b"SMask"),
            ),
            (
                "Image".to_owned(),
                "DeviceGray".to_owned(),
                Some(&Object::Integer(6)),
                Some(&Object::Integer(5)),
                None,
            )
        );
        assert_eq!(decoded(&whole.document, mask), (alpha.clone(), None));
        assert_eq!(
            (number, image, mask),
            (6, 8, 9),
            "page, image, mask in order"
        );
        let (_, second) = page_of(&whole.document, 1);
        let plain = dictionary(&whole.document, image_of(&second));
        assert_eq!(plain.get(b"SMask"), None);
        assert_eq!(decoded(&whole.document, image_of(&second)), (samples, None));
    }
}

/// Verifies: REQ-PDF-234. Technique: boundary, partition. Oracle:
/// specification: samples fewer or more than the size and colour say, an
/// alpha plane of other than a sample a pixel, and an image of no pixels
/// are refused.
#[test]
fn samples_not_as_many_as_the_image_says_are_refused() {
    let refused = |result: Result<Image, Unencoded>| matches!(result, Err(Unencoded::Samples));
    assert!(refused(Image::samples(2, 2, Colour::Rgb, &[0; 11], None)));
    assert!(refused(Image::samples(2, 2, Colour::Rgb, &[0; 13], None)));
    assert!(refused(Image::samples(
        2,
        2,
        Colour::Grey,
        &[0; 4],
        Some(&[0; 3])
    )));
    assert!(refused(Image::samples(0, 2, Colour::Grey, &[], None)));
    assert!(Image::samples(2, 2, Colour::Grey, &[0; 4], Some(&[0; 4])).is_ok());
    assert_eq!(
        Unencoded::Samples.to_string(),
        "the samples are not as many as the image's size and colour say"
    );
}

/// Verifies: REQ-PDF-234. Technique: example. Oracle: arithmetic: a pixel
/// is 72/dpi points; the page's `/MediaBox` and the content stream's
/// matrix are the image's size so (ISO 32000-1 section 8.9.5, an image is
/// drawn into the unit square).
#[test]
fn a_page_measures_its_pixels_at_its_resolution_in_points() {
    let whole = made(vec![page(jpeg(300, 450), 150, Turn::Right)], information());
    let (_, page) = page_of(&whole.document, 0);
    assert_eq!(media_box(&page), [0.0, 0.0, 144.0, 216.0]);
    let (content, _) = decoded(&whole.document, number(&page, b"Contents"));
    assert_eq!(content, b"q 144.0 0 0 216.0 0 0 cm /Im0 Do Q\n");
    let whole = made(vec![page_at(25, 13, 300)], information());
    let (_, page) = page_of(&whole.document, 0);
    assert_eq!(
        media_box(&page),
        [0.0, 0.0, 25.0 * 72.0 / 300.0, 13.0 * 72.0 / 300.0]
    );
}

/// A JPEG page of `width` by `height` pixels at `resolution`; the test's
/// pages are [`JPEG`]'s, whose header the writer does not read.
fn page_at(width: u32, height: u32, resolution: u32) -> Page {
    page(jpeg(width, height), resolution, Turn::Upright)
}

/// Verifies: REQ-PDF-234. Technique: boundary. Oracle: specification (ISO
/// 19005-2 section 6.1.13): a page is 3 to 14 400 points each way, its
/// pixels no more than PDF/A's largest integer; a page past either, or of
/// no resolution, is refused and named.
#[test]
fn a_page_outside_pdf_a_s_limits_is_refused_by_its_number() {
    for (width, height, resolution) in [
        (3, 3, 72),
        (14_400, 14_400, 72),
        (12, 12, 288),
        (2_147_483_647, 200_000_000, 4_294_967_295),
    ] {
        assert!(attempt(vec![page_at(width, height, resolution)], information()).is_ok());
    }
    for (width, height, resolution) in [
        (2, 3, 72),
        (3, 2, 72),
        (14_401, 3, 72),
        (3, 14_401, 72),
        (11, 11, 288),
        (3, 3, 0),
        (2_147_483_648, 200_000_000, 4_294_967_295),
    ] {
        let refused = attempt(
            vec![page_at(3, 3, 72), page_at(width, height, resolution)],
            information(),
        );
        assert!(
            matches!(refused, Err(Unwritten::Size { page: 2 })),
            "{width} by {height} at {resolution}"
        );
    }
    assert_eq!(
        Unwritten::Size { page: 2 }.to_string(),
        "page 2 is not 3 to 14 400 points each way at its resolution"
    );
}

/// The text of the XMP element `name` in `space`, at any depth below
/// `element`.
fn xmp<'a>(element: &'a atomos_xml::Element<Space>, space: Space, name: &str) -> Option<&'a str> {
    if element.is(space, name) {
        return Some(element.text.as_str());
    }
    element
        .children
        .iter()
        .find_map(|child| xmp(child, space, name))
}

/// The namespaces of PDF/A's XMP the test tells apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Space {
    /// Dublin Core.
    Dc,
    /// XMP's basic properties.
    Xmp,
    /// Adobe PDF's properties.
    Pdf,
    /// PDF/A's identification.
    PdfaId,
    /// RDF, XML's own and any other.
    Other,
}

impl atomos_xml::Spaces for Space {
    fn named(namespace: Option<&[u8]>) -> Self {
        match namespace {
            Some(b"http://purl.org/dc/elements/1.1/") => Self::Dc,
            Some(b"http://ns.adobe.com/xap/1.0/") => Self::Xmp,
            Some(b"http://ns.adobe.com/pdf/1.3/") => Self::Pdf,
            Some(b"http://www.aiim.org/pdfa/ns/id/") => Self::PdfaId,
            _ => Self::Other,
        }
    }
}

/// An XMP date, `YYYY-MM-DDThh:mm:ss` and its offset `+hh:mm`, as the
/// reader's date.
fn xmp_date(text: &str) -> DateTime {
    let field = |at: usize| {
        text.get(at..at + 2)
            .and_then(|digits| digits.parse::<u8>().ok())
            .expect("two digits")
    };
    let sign: i8 = if text.get(19..20) == Some("-") { -1 } else { 1 };
    let offset = |at: usize| sign * i8::try_from(field(at)).expect("small");
    DateTime {
        year: text
            .get(..4)
            .and_then(|year| year.parse().ok())
            .expect("a year"),
        month: field(5),
        day: field(8),
        hour: field(11),
        minute: field(14),
        second: field(17),
        utc_offset_hour: offset(20),
        utc_offset_minute: offset(23),
    }
}

/// The `dc:title` of the XMP packet `root` in the default language: the
/// text of its `rdf:Alt`'s item of `xml:lang="x-default"`.
fn default_title(root: &atomos_xml::Element<Space>) -> Option<String> {
    let rdf = root.children.first()?;
    let description = rdf.children.first()?;
    let title = description.child(Space::Dc, "title")?;
    let alternatives = title.children.first()?;
    alternatives
        .children
        .iter()
        .find(|item| {
            item.attributes
                .iter()
                .any(|attribute| attribute.name == "lang" && attribute.value == "x-default")
        })
        .map(|item| item.text.clone())
}

/// The metadata of `whole`: its stream's dictionary and its packet.
fn metadata(whole: &Whole) -> (Dictionary, Vec<u8>) {
    let catalogue = dictionary(
        &whole.document,
        whole.document.cross_reference().catalogue().number,
    );
    let number = number(&catalogue, b"Metadata");
    let Indirect::Stream(stream) = object(&whole.document, number) else {
        panic!("the metadata is a stream");
    };
    (stream.dictionary().clone(), stream.data().to_vec())
}

/// A text string of PDF read as text: UTF-16BE after its byte order mark,
/// else ASCII.
fn text_string(bytes: &[u8]) -> String {
    match bytes.strip_prefix(&[0xfe, 0xff]) {
        Some(units) => String::from_utf16(
            &units
                .as_chunks::<2>()
                .0
                .iter()
                .map(|unit| u16::from_be_bytes(*unit))
                .collect::<Vec<_>>(),
        )
        .expect("UTF-16"),
        None => String::from_utf8(bytes.to_vec()).expect("ASCII"),
    }
}

/// Verifies: REQ-PDF-234. Technique: example, pairwise (a title with
/// markup's characters and beyond ASCII, and none; dates east and west of
/// UTC and at it). Oracle: specification (ISO 19005-2 sections 6.6.2.1,
/// 6.6.3 and 6.6.4): the metadata a stream of XMP not compressed, no
/// identification of a part and conformance (not claimed before veraPDF has
/// passed the files, D-20261227-2102), and each pair the same -- `/Title` and
/// `dc:title`, `/Creator` and `xmp:CreatorTool`, `/Producer` and
/// `pdf:Producer`, `/CreationDate` and `xmp:CreateDate`, `/ModDate` and
/// `xmp:ModifyDate` -- read back by the one XML reader and the one reader
/// of PDF's dates.
#[test]
fn the_metadata_and_the_document_information_say_the_same() {
    let west = DateTime {
        utc_offset_hour: -3,
        utc_offset_minute: -30,
        ..BERLIN
    };
    let behind = DateTime {
        utc_offset_hour: 0,
        utc_offset_minute: -30,
        ..BERLIN
    };
    let utc = DateTime {
        utc_offset_hour: 0,
        ..BERLIN
    };
    let cases = [
        (
            Some("<Briefe & \"Rechnungen\"> Gr\u{fc}\u{df}e\n\t'2026'"),
            BERLIN,
            "D:20261221090507+01'00'",
        ),
        (Some("Letter"), west, "D:20261221090507-03'30'"),
        (None, behind, "D:20261221090507-00'30'"),
        (None, utc, "D:20261221090507+00'00'"),
    ];
    for (title, created, said) in cases {
        let information = Information {
            title: title.map(str::to_owned),
            creator: "atomos & Co's <Scanner>".to_owned(),
            created,
        };
        let whole = made(vec![page_at(16, 8, 72)], information.clone());
        let (stream, packet) = metadata(&whole);
        assert_eq!(
            (
                name(&stream, b"Type"),
                name(&stream, b"Subtype"),
                stream.get(b"Filter")
            ),
            ("Metadata".to_owned(), "XML".to_owned(), None),
            "an XMP stream, not compressed"
        );
        assert!(
            packet
                .starts_with(b"<?xpacket begin=\"\xef\xbb\xbf\" id=\"W5M0MpCehiHzreSzNTczkc9d\"?>")
        );
        assert!(packet.ends_with(b"<?xpacket end=\"w\"?>"));
        let bounds = atomos_xml::Bounds {
            bytes: 1 << 16,
            depth: 16,
            elements: 64,
            attributes: 16,
            declarations: 16,
            text: 1 << 12,
            namespaces: 16,
            definitions: 0,
        };
        let root = atomos_xml::read::<Space>(&packet, &bounds).expect("the packet reads");
        assert_eq!(
            (
                xmp(&root, Space::PdfaId, "part"),
                xmp(&root, Space::PdfaId, "conformance")
            ),
            (None, None),
            "no conformance claimed before veraPDF has passed the files"
        );
        let trailer = whole
            .document
            .cross_reference()
            .trailer()
            .expect("a trailer");
        let info = trailer
            .reference(b"Info")
            .expect("the document information");
        let info = dictionary(&whole.document, info.number);
        // /Title and dc:title.
        let title_said = info
            .get(b"Title")
            .map(|_| text_string(&string(&info, b"Title")));
        assert_eq!(title_said.as_deref(), title);
        let alternative = default_title(&root);
        assert_eq!(alternative.as_deref(), title);
        // /Creator and xmp:CreatorTool; /Producer and pdf:Producer.
        assert_eq!(text_string(&string(&info, b"Creator")), information.creator);
        assert_eq!(
            xmp(&root, Space::Xmp, "CreatorTool"),
            Some(information.creator.as_str())
        );
        assert_eq!(text_string(&string(&info, b"Producer")), PRODUCER);
        assert_eq!(xmp(&root, Space::Pdf, "Producer"), Some(PRODUCER));
        // /CreationDate and xmp:CreateDate; /ModDate and xmp:ModifyDate.
        for (key, property) in [
            (&b"CreationDate"[..], "CreateDate"),
            (b"ModDate", "ModifyDate"),
        ] {
            let date = string(&info, key);
            assert_eq!(date, said.as_bytes());
            assert_eq!(DateTime::read(&date).expect("a date"), created);
            assert_eq!(
                xmp_date(xmp(&root, Space::Xmp, property).expect("a date")),
                created
            );
        }
    }
}

/// Verifies: REQ-PDF-234. Technique: example. Oracle: specification (ISO
/// 19005-2 sections 6.1.2, 6.1.3 and 6.2.3): the header `%PDF-1.7` and
/// its binary comment, a trailer with `/ID` and without `/Encrypt`, and
/// one output intent `/GTS_PDFA1` whose profile, three components, reads
/// through atomos-colour as RGB, the bytes of its sRGB.
#[test]
fn the_output_intent_is_srgb_s_profile_in_a_pdf_1_7_file() {
    let whole = made(vec![page_at(16, 8, 72)], information());
    let bytes: &[u8] = whole.bytes.as_ref();
    assert!(
        bytes.starts_with(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n"),
        "{:?}",
        bytes.get(..16)
    );
    let trailer = whole
        .document
        .cross_reference()
        .trailer()
        .expect("a trailer");
    assert!(trailer.contains_key(b"ID".as_slice()));
    assert!(!trailer.contains_key(b"Encrypt".as_slice()));
    let catalogue = dictionary(
        &whole.document,
        whole.document.cross_reference().catalogue().number,
    );
    let Some(Object::Array(intents)) = catalogue.get(b"OutputIntents") else {
        panic!("no output intents: {catalogue:?}");
    };
    let [Object::Dictionary(intent)] = intents.as_slice() else {
        panic!("one output intent: {intents:?}");
    };
    assert_eq!(name(intent, b"Type"), "OutputIntent");
    assert_eq!(name(intent, b"S"), "GTS_PDFA1");
    assert_eq!(
        string(intent, b"OutputConditionIdentifier"),
        b"sRGB IEC61966-2.1"
    );
    let profile = number(intent, b"DestOutputProfile");
    assert_eq!(
        dictionary(&whole.document, profile).get(b"N"),
        Some(&Object::Integer(3))
    );
    let (icc, _) = decoded(&whole.document, profile);
    assert_eq!(
        Profile::read(&icc).expect("a profile").kind(),
        Some(Kind::Rgb)
    );
    assert_eq!(icc, Profile::srgb().encoded().expect("sRGB"));
}

/// Verifies: REQ-PDF-234. Technique: partition, boundary. Oracle:
/// specification: no page; a title or a creator XML 1.0 cannot hold or
/// longer than PDF/A's longest string, 32 767 bytes (ISO 19005-2 section
/// 6.1.13); and a date no reader of PDF reads back as itself are refused,
/// each named.
#[test]
fn a_document_pdf_a_cannot_say_is_refused() {
    let empty = attempt(Vec::new(), information());
    assert!(matches!(empty, Err(Unwritten::Empty)), "{empty:?}");
    let longest = "a".repeat(32_767);
    let with = |title: &str, creator: &str| Information {
        title: Some(title.to_owned()),
        creator: creator.to_owned(),
        created: BERLIN,
    };
    assert!(attempt(vec![page_at(16, 8, 72)], with(&longest, "atomos")).is_ok());
    for (information, key) in [
        (with("a\u{1}b", "atomos"), "Title"),
        (with(&format!("{longest}a"), "atomos"), "Title"),
        // Beyond ASCII, two bytes a character and the byte order mark.
        (with(&"\u{e9}".repeat(16_383), "atomos"), "Title"),
        (with("Letter", "\u{fffe}"), "Creator"),
    ] {
        let refused = attempt(vec![page_at(16, 8, 72)], information);
        assert!(
            matches!(&refused, Err(Unwritten::Text { key: said }) if *said == key),
            "{key}: {refused:?}"
        );
    }
    for date in [
        DateTime {
            month: 13,
            ..BERLIN
        },
        DateTime {
            year: 10_000,
            ..BERLIN
        },
        DateTime { hour: 24, ..BERLIN },
        DateTime {
            utc_offset_hour: -1,
            utc_offset_minute: 30,
            ..BERLIN
        },
    ] {
        let refused = attempt(
            vec![page_at(16, 8, 72)],
            Information {
                created: date,
                ..information()
            },
        );
        assert!(
            matches!(refused, Err(Unwritten::Date)),
            "{date:?}: {refused:?}"
        );
    }
    assert_eq!(
        Unwritten::Text { key: "Title" }.to_string(),
        "the document's Title cannot be written in PDF/A's metadata"
    );
}

/// A fresh read that opens another file than the one it is given.
struct Elsewhere(Vec<u8>);

impl Reopen for Elsewhere {
    fn open(&self, _bytes: Bytes) -> Result<Document, Unopened> {
        REOPEN.open(Bytes::from(self.0.clone()))
    }
}

/// Verifies: REQ-PDF-234. Technique: fault injection. Oracle: the proof's
/// own refusal: a fresh read that holds other objects than were written
/// refuses the document.
#[test]
fn a_document_whose_fresh_read_says_otherwise_is_refused() {
    let other = made(vec![page_at(32, 8, 72)], information());
    let refused = write(
        &ImageDocument {
            pages: vec![page_at(16, 8, 72)],
            information: information(),
        },
        &Elsewhere(other.bytes.as_ref().to_vec()),
    );
    assert!(
        matches!(refused, Err(Unwritten::Unproven(Uncopied::Otherwise(_)))),
        "{refused:?}"
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-PDF-234. Technique: property. Oracle: arithmetic: a
    /// page of any size at any resolution measures its pixels times 72/dpi
    /// points each way where that is 3 to 14 400, and is refused as page 1
    /// otherwise.
    #[test]
    fn any_page_measures_72_points_an_inch_or_is_refused(
        width in 1..40_000_u32,
        height in 1..40_000_u32,
        resolution in 1..2_400_u32,
    ) {
        let points = |pixels: u32| f64::from(pixels) * 72.0 / f64::from(resolution);
        let within = |points: f64| (3.0..=14_400.0).contains(&points);
        match attempt(vec![page_at(width, height, resolution)], information()) {
            Ok(whole) => {
                prop_assert!(within(points(width)) && within(points(height)));
                let (_, page) = page_of(&whole.document, 0);
                prop_assert_eq!(media_box(&page), vec![0.0, 0.0, points(width), points(height)]);
            }
            Err(refused) => {
                prop_assert!(!within(points(width)) || !within(points(height)));
                prop_assert!(matches!(refused, Unwritten::Size { page: 1 }), "{:?}", refused);
            }
        }
    }
}
