// SPDX-License-Identifier: Apache-2.0

//! What holds for every record and every byte string, not just the chosen
//! ones: the orientations are the square's symmetries; metadata written is
//! read back, the location gone where it was removed; a record read is
//! written back whole within a JPEG's `APP1` segment; and no bytes make a
//! reader or a writer panic.

use atomos_metadata::Orientation;
use atomos_metadata::allowed::exif::{self, Directory, Entry, Kind};
use atomos_metadata::allowed::{Location, Privacy, Record};
use proptest::prelude::*;

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    #[test]
    fn turns_and_mirrors_are_the_squares_symmetries(turns in 0_u8..4, mirrored in any::<bool>()) {
        let orientation = Orientation::new(turns, mirrored);
        let right = |orientation: Orientation| orientation.then(Orientation::new(1, false));
        let mirror = Orientation::new(0, true);
        prop_assert_eq!(right(right(right(right(orientation)))), orientation);
        prop_assert_eq!(orientation.then(mirror).then(mirror), orientation);
        prop_assert_eq!(orientation.flipped_vertically().flipped_vertically(), orientation);
        prop_assert_eq!(right(orientation.then(Orientation::new(3, false))), orientation);
        prop_assert_eq!(Orientation::of_exif(orientation.exif()), Some(orientation));
    }

    #[test]
    fn written_metadata_reads_back_without_its_location_where_removed(
        values in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 1..40), 3),
        orientation in 1_u16..=8,
    ) {
        let entry = |directory, tag, value: &Vec<u8>| Entry {
            directory,
            tag,
            kind: Kind::Undefined,
            count: u32::try_from(value.len()).expect("short"),
            value: value.clone(),
        };
        let record = Record {
            orientation: None,
            entries: vec![
                entry(Directory::Image, 0x010f, &values[0]),
                entry(Directory::Photo, 0xa431, &values[1]),
                entry(Directory::Location, 0x0002, &values[2]),
            ],
            more_images: false,
        };
        let kept = exif::read(&record.exif(Location::Kept, orientation).expect("a block")).expect("a block");
        prop_assert_eq!(kept.orientation, Some(orientation));
        prop_assert_eq!(&kept.entries, &record.entries);
        let removed = exif::read(&record.exif(Location::Removed, 1).expect("a block")).expect("a block");
        prop_assert!(removed.entries.iter().all(|entry| entry.directory != Directory::Location));
        prop_assert_eq!(removed.entries.len(), 1);
    }

    #[test]
    fn a_record_read_is_written_back_whole(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        for input in [&b"II*\0"[..], b"MM\0*"].map(|prefix| [prefix, &bytes].concat()) {
            let Ok(record) = atomos_metadata::allowed::read(&input) else {
                continue;
            };
            let public: Vec<&Entry> = record
                .entries
                .iter()
                .filter(|entry| atomos_metadata::allowed::privacy(entry.directory, entry.tag) == Some(Privacy::Public))
                .collect();
            let removed = record.exif(Location::Removed, 1).expect("a record read is written");
            prop_assert!(removed.len() <= atomos_metadata::allowed::jpeg::LARGEST_BLOCK);
            let again = exif::read(&removed).expect("a block the writer wrote");
            prop_assert_eq!(again.entries.iter().collect::<Vec<_>>(), public);
            prop_assert_eq!(again.orientation, Some(1));
            let kept = exif::read(&record.exif(Location::Kept, 6).expect("a record read is written")).expect("a block the writer wrote");
            prop_assert_eq!(&kept.entries, &record.entries);
            prop_assert_eq!(kept.orientation, Some(6));
        }
    }

    #[test]
    fn no_bytes_make_a_reader_panic(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = atomos_metadata::allowed::read(&bytes);
        let _ = exif::read(&bytes);
        let _ = atomos_metadata::allowed::jpeg::with_exif(&bytes, b"II*\0");
        let _ = atomos_metadata::allowed::png::with_exif(&bytes, b"II*\0");
        for prefix in [&b"II*\0"[..], b"MM\0*", &[0xff, 0xd8, 0xff, 0xe1]] {
            let _ = atomos_metadata::allowed::read(&[prefix, &bytes].concat());
        }
    }
}
