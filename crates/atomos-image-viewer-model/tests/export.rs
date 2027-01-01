// SPDX-License-Identifier: GPL-3.0-or-later

//! Saving and exporting a camera's photo end to end, on the bytes: the
//! metadata rebuilt from the allow-list with the location and the
//! personal data gone on export, kept on Save a Copy, and a turned JPEG
//! saved losslessly: its compressed data kept, its metadata written fresh
//! with the new orientation (the owner's IQ-1).

mod common;

use atomos_image_viewer_model::edit::Edit;
use atomos_image_viewer_model::picture::Picture;
use atomos_image_viewer_model::pipeline::Source;
use atomos_image_viewer_model::saving::{Action, Encoding, Format, Original, plan};
use atomos_metadata::Orientation;
use atomos_metadata::allowed::exif::Directory;
use atomos_metadata::allowed::{Location, Privacy, Record, SOFTWARE, jpeg, png};

use common::png::{chunk, written};

/// Whether `record` holds an entry of the location's directory.
fn has_location(record: &Record) -> bool {
    record
        .entries
        .iter()
        .any(|entry| entry.directory == Directory::Location)
}

/// A big-endian EXIF directory's entry: tag, kind, count, and its value
/// or offset.
fn entry(tag: u16, kind: u16, count: u32, value: [u8; 4]) -> Vec<u8> {
    [
        &tag.to_be_bytes()[..],
        &kind.to_be_bytes(),
        &count.to_be_bytes(),
        &value,
    ]
    .concat()
}

/// A camera's EXIF block, big-endian: make, model, orientation 6 and the
/// camera's software in IFD0; the capture time, a body serial number, a
/// maker note and a comment in the photo's directory; a latitude in the
/// location's; and a thumbnail directory (IFD1) after IFD0.
fn camera_block() -> Vec<u8> {
    let offset = |at: usize| u32::try_from(at).expect("small").to_be_bytes();
    // IFD0 at 8: 6 entries; then its data.
    let image_at = 8;
    let image_data = image_at + 2 + 6 * 12 + 4;
    let make = b"Camera\0\0";
    let model = b"Model X\0";
    let software = b"Firmware 1.0\0\0";
    let photo_at = image_data + make.len() + model.len() + software.len();
    let photo_data = photo_at + 2 + 4 * 12 + 4;
    let original = b"2026:12:21 07:30:00\0";
    let serial = b"SERIAL-123456\0";
    let note = b"MAKERNOTE-SECRET";
    let comment = b"ASCII\0\0\0home address";
    let location_at = photo_data + original.len() + serial.len() + note.len() + comment.len();
    let location_data = location_at + 2 + 2 * 12 + 4;
    let thumbnail_at = location_data + 24;
    let mut block = b"MM\0*".to_vec();
    block.extend_from_slice(&offset(image_at));
    block.extend_from_slice(&6_u16.to_be_bytes());
    block.extend(entry(0x010f, 2, 8, offset(image_data)));
    block.extend(entry(0x0110, 2, 8, offset(image_data + 8)));
    block.extend(entry(0x0112, 3, 1, [0, 6, 0, 0]));
    block.extend(entry(0x0131, 2, 14, offset(image_data + 16)));
    block.extend(entry(0x8769, 4, 1, offset(photo_at)));
    block.extend(entry(0x8825, 4, 1, offset(location_at)));
    block.extend_from_slice(&offset(thumbnail_at));
    block.extend_from_slice(make);
    block.extend_from_slice(model);
    block.extend_from_slice(software);
    assert_eq!(block.len(), photo_at);
    block.extend_from_slice(&4_u16.to_be_bytes());
    block.extend(entry(0x9003, 2, 20, offset(photo_data)));
    block.extend(entry(0x927c, 7, 16, offset(photo_data + 34)));
    block.extend(entry(0x9286, 7, 20, offset(photo_data + 50)));
    block.extend(entry(0xa431, 2, 14, offset(photo_data + 20)));
    block.extend_from_slice(&[0; 4]);
    block.extend_from_slice(original);
    block.extend_from_slice(serial);
    block.extend_from_slice(note);
    block.extend_from_slice(comment);
    assert_eq!(block.len(), location_at);
    block.extend_from_slice(&2_u16.to_be_bytes());
    block.extend(entry(0x0001, 2, 2, *b"N\0\0\0"));
    block.extend(entry(0x0002, 5, 3, offset(location_data)));
    block.extend_from_slice(&[0; 4]);
    for number in [52_u32, 1, 31, 1, 4_321, 100] {
        block.extend_from_slice(&number.to_be_bytes());
    }
    assert_eq!(block.len(), thumbnail_at);
    block.extend_from_slice(&1_u16.to_be_bytes());
    block.extend(entry(0x0201, 4, 1, [0, 0, 0, 0]));
    block.extend_from_slice(&[0; 4]);
    block
}

/// The compressed rest of a JPEG: a table, a scan, an end.
const SCAN: [u8; 14] = [
    0xff, 0xdb, 0x00, 0x03, 0x00, 0xff, 0xda, 0x00, 0x02, 0x12, 0xff, 0x00, 0xff, 0xd9,
];

/// A camera's JPEG: its EXIF, an XMP packet with a location, the scan.
fn camera_jpeg() -> Vec<u8> {
    let block = camera_block();
    let exif_length = u16::try_from(block.len() + 8).expect("short").to_be_bytes();
    let xmp = b"http://ns.adobe.com/xap/1.0/\0<x:xmpmeta><exif:GPSLatitude>52,31.0N</exif:GPSLatitude></x:xmpmeta>";
    let xmp_length = u16::try_from(xmp.len() + 2).expect("short").to_be_bytes();
    [
        &[0xff, 0xd8, 0xff, 0xe1][..],
        &exif_length,
        b"Exif\0\0",
        &block,
        &[0xff, 0xe1],
        &xmp_length,
        xmp,
        &SCAN,
    ]
    .concat()
}

/// What an encoder writes for the rendered pixels: a JFIF header and the
/// scan, no metadata.
fn encoded_jpeg() -> Vec<u8> {
    [&[0xff, 0xd8, 0xff, 0xe0, 0x00, 0x07][..], b"JFIF\0", &SCAN].concat()
}

/// The camera's JPEG as opened.
fn camera() -> Original {
    Original {
        format: Format::Jpeg,
        eight_bit: true,
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[test]
fn a_cameras_metadata_is_read_through_its_allow_list() {
    let record = atomos_metadata::allowed::read(&camera_jpeg()).expect("a camera's JPEG");
    assert_eq!(record.orientation, Some(6));
    assert!(has_location(&record));
    let tags: Vec<(Directory, u16)> = record
        .entries
        .iter()
        .map(|entry| (entry.directory, entry.tag))
        .collect();
    assert_eq!(
        tags,
        vec![
            (Directory::Image, 0x010f),
            (Directory::Image, 0x0110),
            (Directory::Photo, 0x9003),
            (Directory::Photo, 0xa431),
            (Directory::Location, 0x0001),
            (Directory::Location, 0x0002),
        ]
    );
}

#[test]
fn an_export_carries_no_location_and_no_personal_data() {
    let record = atomos_metadata::allowed::read(&camera_jpeg()).expect("a camera's JPEG");
    let mut edit = Edit::default();
    edit.adjustments.light.exposure = 0.3;
    let exported = plan(
        camera(),
        &record,
        &edit,
        Action::Export {
            format: Format::Jpeg,
            location: Location::default(),
        },
    )
    .expect("a plan");
    assert_eq!(exported.encoding, Encoding::Pixels(Format::Jpeg));
    let file = jpeg::with_exif(
        &encoded_jpeg(),
        &record.exif(exported.location, 1).expect("a block"),
    )
    .expect("an exported JPEG");
    let read = atomos_metadata::allowed::read(&file).expect("the exported JPEG");
    assert!(!has_location(&read));
    assert_eq!(read.orientation, Some(1));
    for gone in [
        &b"SERIAL-123456"[..],
        b"MAKERNOTE-SECRET",
        b"home address",
        b"Firmware",
        b"GPSLatitude",
        &[0, 0, 0x10, 0xe1],
    ] {
        assert!(!contains(&file, gone), "{}", String::from_utf8_lossy(gone));
    }
    for kept in [
        &b"Camera\0"[..],
        b"Model X",
        b"2026:12:21 07:30:00",
        SOFTWARE.as_bytes(),
    ] {
        assert!(contains(&file, kept), "{}", String::from_utf8_lossy(kept));
    }
    assert!(file.ends_with(&[0xff, 0xd9]));
}

#[test]
fn a_motion_photo_turned_is_not_called_lossless() {
    // The camera's JPEG with a video appended after its end, as a motion
    // photo carries one: the save keeps the photo's compressed data, but
    // not the video, and says so.
    let motion = [&camera_jpeg()[..], b"\0\0\0\x18ftypmp42"].concat();
    let record = atomos_metadata::allowed::read(&motion).expect("a motion photo");
    assert!(record.more_images);
    let mut edit = Edit::default();
    edit.framing.orientation = Orientation::new(3, false);
    let saved = plan(camera(), &record, &edit, Action::Save).expect("a plan");
    assert!(matches!(saved.encoding, Encoding::Orientation(_)));
    assert!(!saved.lossless);
    assert!(
        !atomos_metadata::allowed::read(&camera_jpeg())
            .expect("a photo")
            .more_images
    );
}

#[test]
fn the_artists_name_is_personal_and_the_copyright_notice_public() {
    assert_eq!(
        atomos_metadata::allowed::privacy(Directory::Image, 0x013b),
        Some(Privacy::Personal)
    );
    assert_eq!(
        atomos_metadata::allowed::privacy(Directory::Image, 0x8298),
        Some(Privacy::Public)
    );
}

#[test]
fn save_a_copy_keeps_the_location() {
    let record = atomos_metadata::allowed::read(&camera_jpeg()).expect("a camera's JPEG");
    let file = jpeg::with_exif(
        &encoded_jpeg(),
        &record.exif(Location::Kept, 1).expect("a block"),
    )
    .expect("a copy");
    let read = atomos_metadata::allowed::read(&file).expect("the copy");
    assert!(has_location(&read));
    assert!(contains(&file, b"SERIAL-123456"));
}

#[test]
fn a_png_export_carries_its_metadata_in_exif() {
    let record = atomos_metadata::allowed::read(&camera_jpeg()).expect("a camera's JPEG");
    let picture = common::photo::photo(8, 8);
    let encoded = [
        &written(&picture)[..written(&picture).len() - 12],
        &chunk(*b"tEXt", b"Comment\0GPS 52N"),
        &chunk(*b"IEND", &[]),
    ]
    .concat();
    let file = png::with_exif(
        &encoded,
        &record.exif(Location::Removed, 1).expect("a block"),
    )
    .expect("a PNG");
    let read = atomos_metadata::allowed::read(&file).expect("the exported PNG");
    assert!(!has_location(&read));
    assert!(contains(&file, b"Model X"));
    assert!(!contains(&file, b"GPS 52N"));
    assert_eq!(common::png::read(&file), picture);
}

#[test]
fn a_turned_jpeg_keeps_its_compressed_data_and_loses_what_is_not_allowed() {
    let original = camera_jpeg();
    let record = atomos_metadata::allowed::read(&original).expect("a camera's JPEG");
    let mut edit = Edit::default();
    edit.framing.orientation = Orientation::new(3, false);
    let saved = plan(camera(), &record, &edit, Action::Save).expect("a plan");
    assert!(saved.lossless);
    let Encoding::Orientation(value) = saved.encoding else {
        panic!(
            "a turned JPEG keeps its compressed data, not {:?}",
            saved.encoding
        );
    };
    assert_eq!(value, 1);
    let file = jpeg::with_exif(
        &original,
        &record.exif(saved.location, value).expect("a block"),
    )
    .expect("a turned JPEG");
    let read = atomos_metadata::allowed::read(&file).expect("the JPEG");
    assert_eq!(read.orientation, Some(1));
    assert!(has_location(&read), "Save keeps the location");
    assert!(
        file.ends_with(&SCAN),
        "the compressed data is the original's"
    );
    for gone in [
        &b"MAKERNOTE-SECRET"[..],
        b"home address",
        b"Firmware",
        b"xmpmeta",
    ] {
        assert!(!contains(&file, gone), "{}", String::from_utf8_lossy(gone));
    }
}

#[test]
fn the_shown_and_the_saved_orientation_are_one_reading() {
    // A camera's JPEG whose IFD0 names two orientations, 6 and then 3:
    // the camera software's entry made a second orientation.
    let mut original = camera_jpeg();
    let software = [0x01, 0x31, 0x00, 0x02, 0, 0, 0, 14];
    let at = original
        .windows(software.len())
        .position(|window| window == software)
        .expect("the software's entry");
    original[at..at + 12].copy_from_slice(&[0x01, 0x12, 0x00, 0x03, 0, 0, 0, 1, 0, 3, 0, 0]);
    let record = atomos_metadata::allowed::read(&original).expect("a camera's JPEG");
    let source = Source::new(
        Picture::filled(4, 2, [9, 9, 9, 255]).expect("a picture"),
        &record,
    );
    assert_eq!(source.orientation(), Orientation::new(1, false));
    // Turned back by the person, the photo is upright as shown: the save
    // writes 1, from the same reading the screen used.
    let mut edit = Edit::default();
    edit.framing.orientation = Orientation::new(3, false);
    let saved = plan(camera(), &record, &edit, Action::Save).expect("a plan");
    assert_eq!(saved.encoding, Encoding::Orientation(1));
    assert_eq!(
        source.orientation().then(edit.framing.orientation),
        Orientation::UPRIGHT
    );
}

#[test]
fn a_tiff_and_files_without_exif_are_read_too() {
    let record = atomos_metadata::allowed::read(&camera_block()).expect("a TIFF");
    assert_eq!(record.orientation, Some(6));
    assert_eq!(
        atomos_metadata::allowed::read(&encoded_jpeg()),
        Ok(atomos_metadata::allowed::Record::default())
    );
    assert_eq!(
        atomos_metadata::allowed::read(&written(&common::photo::photo(2, 2))),
        Ok(atomos_metadata::allowed::Record::default())
    );
    assert_eq!(
        atomos_metadata::allowed::read(b"GIF89a"),
        Err(atomos_metadata::allowed::Error::Container)
    );
}
