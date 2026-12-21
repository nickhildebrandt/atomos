// SPDX-License-Identifier: GPL-3.0-or-later

//! What holds for every edit, not just the chosen ones (the research's
//! §7.6): an edit saved as a draft and read again renders the same pixels;
//! any region renders as the same place of the whole, and so an export in
//! stripes is the whole; turns and mirrors are the square's symmetries,
//! pixel for pixel; a perspective's mapping and its inverse compose to the
//! identity; a curve that rises never falls; the proxy is the full render
//! scaled down; undo then redo changes nothing; and metadata written is
//! read back, the location gone where it was removed.

mod common;

use atomos_image_viewer_model::curve::{Curve, Point};
use atomos_image_viewer_model::draft::{self, Draft, Identity};
use atomos_image_viewer_model::edit::{Circle, Crop, Edit, SQUARE, Scalar};
use atomos_image_viewer_model::geometry::{Matrix, Orientation};
use atomos_image_viewer_model::history::History;
use atomos_image_viewer_model::metadata::exif::{self, Directory, Entry, Kind};
use atomos_image_viewer_model::metadata::{self, Privacy, Record};
use atomos_image_viewer_model::picture::Rectangle;
use atomos_image_viewer_model::pipeline::{Renderer, render};
use atomos_image_viewer_model::saving::Location;
use proptest::prelude::*;

use common::photo::{source, whole};

/// A curve of up to five rising points.
fn curve() -> impl Strategy<Value = Curve> {
    proptest::collection::vec((0.0_f32..1.0, 0.0_f32..1.0), 0..5).prop_map(|mut points| {
        points.sort_by(|left, right| left.0.total_cmp(&right.0));
        points.dedup_by(|left, right| left.0 - right.0 < 1e-3);
        let points: Vec<Point> = points.into_iter().map(|(x, y)| Point { x, y }).collect();
        Curve::new(&points).expect("rising points")
    })
}

/// Any edit the model renders.
fn edit() -> impl Strategy<Value = Edit> {
    let scalars = Scalar::all();
    let count = scalars.len();
    (
        proptest::collection::vec((0..count, 0.0_f32..=1.0), 0..6),
        (0_u8..4, any::<bool>()),
        proptest::option::of((0.0_f32..0.3, 0.0_f32..0.3, 0.5_f32..0.7, 0.5_f32..0.7)),
        proptest::option::of((8_u32..40, 8_u32..40)),
        proptest::collection::vec((0.0_f32..0.1, 0.0_f32..0.1), 4),
        proptest::collection::vec((0.1_f32..0.9, 0.1_f32..0.9, 0.01_f32..0.1), 0..3),
        curve(),
    )
        .prop_map(
            move |(chosen, (turns, mirrored), crop, size, corners, circles, master)| {
                let mut edit = Edit::default();
                for (place, fraction) in chosen {
                    let scalar = scalars[place];
                    let range = scalar.range();
                    let value = range.start() + fraction * (range.end() - range.start());
                    scalar.set(&mut edit, value).expect("a value in its range");
                }
                edit.framing.orientation = Orientation::new(turns, mirrored);
                edit.framing.crop = crop.map(|(x, y, width, height)| Crop {
                    x,
                    y,
                    width,
                    height,
                });
                edit.framing.size = size;
                // Each corner moved inwards: the quadrilateral stays convex.
                let inwards = [(1.0, 1.0), (-1.0, 1.0), (-1.0, -1.0), (1.0, -1.0)];
                for ((corner, (x, y)), (sign_x, sign_y)) in edit
                    .framing
                    .perspective
                    .iter_mut()
                    .zip(corners)
                    .zip(inwards)
                {
                    corner.x += sign_x * x;
                    corner.y += sign_y * y;
                }
                edit.red_eye = circles
                    .into_iter()
                    .map(|(x, y, radius)| Circle { x, y, radius })
                    .collect();
                edit.curves.master = master;
                edit
            },
        )
}

/// The property above at a photo larger than the noise reduction's and
/// the widest sharpening's reach together, which the cases' small source
/// is not: a region's margin that fell short would show here, far from
/// the photo's edges.
#[test]
fn a_region_far_inside_a_large_photo_is_the_same_place_of_the_whole() {
    let source = source(240, 160);
    let mut edit = Edit::default();
    edit.noise.luminance = 1.0;
    edit.noise.colour = 1.0;
    edit.sharpening.amount = 2.0;
    edit.sharpening.radius = 3.0;
    let entire = whole(&source, &edit, 1.0);
    for region in [
        Rectangle {
            x: 100,
            y: 70,
            width: 12,
            height: 9,
        },
        Rectangle {
            x: 0,
            y: 0,
            width: 60,
            height: 50,
        },
        Rectangle {
            x: 190,
            y: 120,
            width: 50,
            height: 40,
        },
    ] {
        let part = render(&source, &edit, region, 1.0).expect("a region");
        for row in 0..region.height {
            for column in 0..region.width {
                assert_eq!(
                    part.pixel(column, row),
                    entire.pixel(region.x + column, region.y + row),
                    "{region:?} at {column}, {row}"
                );
            }
        }
    }
}

proptest! {
    #[test]
    fn an_edit_saved_and_reopened_renders_the_same_pixels(edit in edit(), length in any::<u64>()) {
        prop_assert_eq!(edit.check(), Ok(()));
        let draft = Draft {
            identity: Identity { length, seconds: -5, nanoseconds: 7 },
            edit,
        };
        let reopened = draft::read(&draft.bytes()).expect("a draft read back");
        prop_assert_eq!(&reopened, &draft);
        let source = source(24, 16);
        prop_assert_eq!(whole(&source, &reopened.edit, 1.0), whole(&source, &draft.edit, 1.0));
    }

    #[test]
    fn stripes_of_a_render_are_the_whole_render(edit in edit(), rows in 1_u32..9, scale in 0.4_f64..=1.0) {
        let source = source(24, 16);
        let entire = whole(&source, &edit, scale);
        let mut renderer = Renderer::default();
        let mut pixels = Vec::new();
        for stripe in Rectangle::whole(entire.width(), entire.height()).stripes(rows) {
            pixels.extend(renderer.render(&source, &edit, stripe, scale).expect("a stripe").into_pixels());
        }
        prop_assert_eq!(pixels, entire.into_pixels());
    }

    #[test]
    fn a_region_is_the_same_place_of_the_whole(
        edit in edit(),
        corner in (0_u32..1000, 0_u32..1000),
        extent in (0_u32..1000, 0_u32..1000),
        scale in 0.4_f64..=1.0,
    ) {
        let source = source(24, 16);
        let entire = whole(&source, &edit, scale);
        let (width, height) = (entire.width(), entire.height());
        // Thousandths of a side, in whole pixels below its length.
        let place = |thousandths: u32, length: u32| thousandths * length / 1000;
        let (x, y) = (place(corner.0, width), place(corner.1, height));
        let region = Rectangle {
            x,
            y,
            width: 1 + place(extent.0, width - x),
            height: 1 + place(extent.1, height - y),
        };
        let part = render(&source, &edit, region, scale).expect("a region");
        for row in 0..region.height {
            for column in 0..region.width {
                prop_assert_eq!(
                    part.pixel(column, row),
                    entire.pixel(region.x + column, region.y + row)
                );
            }
        }
    }

    #[test]
    fn a_kept_render_is_the_render_made_anew(first in edit(), mut second in edit()) {
        second.framing = first.framing.clone();
        second.red_eye = first.red_eye.clone();
        second.noise = first.noise;
        let source = source(24, 16);
        let canvas = Rectangle::whole(
            source.layout(&first).expect("a layout").width(),
            source.layout(&first).expect("a layout").height(),
        );
        let mut renderer = Renderer::default();
        renderer.render(&source, &first, canvas, 1.0).expect("a render");
        let kept = renderer.render(&source, &second, canvas, 1.0).expect("a render");
        prop_assert_eq!(kept, render(&source, &second, canvas, 1.0).expect("a render"));
    }

    #[test]
    fn turns_and_mirrors_are_the_squares_symmetries(turns in 0_u8..4, mirrored in any::<bool>()) {
        let orientation = Orientation::new(turns, mirrored);
        let right = |orientation: Orientation| orientation.turned_right();
        prop_assert_eq!(right(right(right(right(orientation)))), orientation);
        prop_assert_eq!(orientation.flipped_horizontally().flipped_horizontally(), orientation);
        prop_assert_eq!(orientation.flipped_vertically().flipped_vertically(), orientation);
        prop_assert_eq!(orientation.turned_left().turned_right(), orientation);
        prop_assert_eq!(Orientation::of_exif(orientation.exif()), Some(orientation));
    }

    #[test]
    fn a_turned_render_is_the_upright_one_turned(turns in 0_u8..4, mirrored in any::<bool>()) {
        let source = source(12, 8);
        let upright = whole(&source, &Edit::default(), 1.0);
        let mut edit = Edit::default();
        edit.framing.orientation = Orientation::new(turns, mirrored);
        let turned = whole(&source, &edit, 1.0);
        for y in 0..upright.height() {
            for x in 0..upright.width() {
                let mirrored_x = if mirrored { upright.width() - 1 - x } else { x };
                let (width, height) = (upright.width(), upright.height());
                let (to_x, to_y) = match turns {
                    0 => (mirrored_x, y),
                    1 => (height - 1 - y, mirrored_x),
                    2 => (width - 1 - mirrored_x, height - 1 - y),
                    _ => (y, width - 1 - mirrored_x),
                };
                prop_assert_eq!(turned.pixel(to_x, to_y), upright.pixel(x, y));
            }
        }
    }

    #[test]
    fn a_perspective_and_its_inverse_compose_to_the_identity(
        corners in proptest::collection::vec((0.0_f64..0.3, 0.0_f64..0.3), 4),
        x in 0.0_f64..1.0,
        y in 0.0_f64..1.0,
    ) {
        let inwards = [(0.0, 0.0, 1.0, 1.0), (1.0, 0.0, -1.0, 1.0), (1.0, 1.0, -1.0, -1.0), (0.0, 1.0, 1.0, -1.0)];
        let quadrilateral: Vec<(f64, f64)> = corners
            .iter()
            .zip(inwards)
            .map(|((dx, dy), (x, y, sign_x, sign_y))| (x + sign_x * dx, y + sign_y * dy))
            .collect();
        let matrix = Matrix::square_to(quadrilateral.try_into().expect("four corners")).expect("convex");
        let inverse = matrix.inverse().expect("invertible");
        let (back_x, back_y) = inverse.times(&matrix).apply(x, y).expect("finite");
        prop_assert!((back_x - x).abs() < 1e-9 && (back_y - y).abs() < 1e-9);
    }

    #[test]
    fn a_rising_curve_never_falls(curve in curve()) {
        let mut previous = curve.at(0.0);
        for step in 1..=500_u16 {
            let value = curve.at(f32::from(step) / 500.0);
            let rising = curve.points().windows(2).all(|pair| pair[1].y >= pair[0].y);
            if rising {
                prop_assert!(value >= previous - 1e-6);
            }
            prop_assert!((0.0..=1.0).contains(&value));
            previous = value;
        }
    }

    #[test]
    fn undo_then_redo_changes_nothing(stops in proptest::collection::vec(-5.0_f32..5.0, 1..20), back in 0_usize..20) {
        let mut history = History::new(Edit::default());
        for stop in stops {
            let mut edit = history.current().clone();
            edit.light.exposure = stop;
            history.record(edit);
        }
        let before = history.current().clone();
        let mut undone = 0;
        while undone < back && history.undo().is_some() {
            undone += 1;
        }
        for _ in 0..undone {
            history.redo();
        }
        prop_assert_eq!(history.current(), &before);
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
        prop_assert!(!removed.has_location());
        prop_assert_eq!(removed.entries.len(), 1);
    }

    #[test]
    fn no_bytes_make_a_reader_panic(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = draft::read(&bytes);
        let _ = metadata::read(&bytes);
        let _ = exif::read(&bytes);
        let _ = metadata::jpeg::with_exif(&bytes, b"II*\0");
        let _ = metadata::png::with_exif(&bytes, b"II*\0");
        for prefix in [&b"II*\0"[..], b"MM\0*", &[0xff, 0xd8, 0xff, 0xe1]] {
            let _ = metadata::read(&[prefix, &bytes].concat());
        }
    }

    #[test]
    fn a_record_read_is_written_back_whole(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        for input in [&b"II*\0"[..], b"MM\0*"].map(|prefix| [prefix, &bytes].concat()) {
            let Ok(record) = metadata::read(&input) else {
                continue;
            };
            let public: Vec<&Entry> = record
                .entries
                .iter()
                .filter(|entry| metadata::privacy(entry.directory, entry.tag) == Some(Privacy::Public))
                .collect();
            let removed = record.exif(Location::Removed, 1).expect("a record read is written");
            prop_assert!(removed.len() <= metadata::jpeg::LARGEST_BLOCK);
            let again = exif::read(&removed).expect("a block the model wrote");
            prop_assert_eq!(again.entries.iter().collect::<Vec<_>>(), public);
            prop_assert_eq!(again.orientation, Some(1));
            let kept = exif::read(&record.exif(Location::Kept, 6).expect("a record read is written")).expect("a block the model wrote");
            prop_assert_eq!(&kept.entries, &record.entries);
            prop_assert_eq!(kept.orientation, Some(6));
        }
    }
}

#[test]
fn the_proxy_is_the_full_render_scaled_down() {
    let source = source(48, 32);
    let mut edit = Edit::default();
    edit.light.exposure = 0.5;
    edit.light.contrast = 0.4;
    edit.colour.saturation = 0.3;
    edit.white_balance.temperature = 0.3;
    let full = whole(&source, &edit, 1.0);
    let proxy = whole(&source, &edit, 0.5);
    let linear = |byte: u8| {
        let encoded = f64::from(byte) / 255.0;
        if encoded <= 0.040_45 {
            encoded / 12.92
        } else {
            ((encoded + 0.055) / 1.055).powf(2.4)
        }
    };
    let mut total = 0.0;
    for y in 0..proxy.height() {
        for x in 0..proxy.width() {
            let got = proxy.pixel(x, y).expect("a pixel");
            for (channel, value) in got.iter().take(3).enumerate() {
                let mean: f64 = [(0, 0), (1, 0), (0, 1), (1, 1)]
                    .iter()
                    .map(|(dx, dy)| {
                        linear(full.pixel(2 * x + dx, 2 * y + dy).expect("a pixel")[channel])
                    })
                    .sum::<f64>()
                    / 4.0;
                total += (linear(*value) - mean).abs();
            }
        }
    }
    let mean = total / f64::from(proxy.width() * proxy.height() * 3);
    assert!(mean < 0.01, "the proxy is {mean} off in linear light");
}

#[test]
fn the_neutral_edit_reproduces_the_source_at_full_scale() {
    let source = source(40, 30);
    assert_eq!(
        whole(&source, &Edit::default(), 1.0),
        source.picture().clone()
    );
    let mut corrected = Edit::default();
    corrected.framing.perspective = SQUARE;
    assert_eq!(whole(&source, &corrected, 1.0), source.picture().clone());
}
