// SPDX-License-Identifier: Apache-2.0

//! OpenRaster as other programs write it, and atomos's file as they read
//! it (§7: held to implementations that are not ours). The fixtures are
//! MyPaint 2.0.1's and Krita 5.2's, Debian 13's, made by
//! `tests/fixtures/interoperability/make-fixtures.sh` from content atomos
//! chose: a painting MyPaint wrote, the same opened and exported by Krita,
//! and the golden project atomos writes opened and saved again by each. A
//! layer's pixels are decoded by the `png` crate, a decoder that is not
//! this crate, and held to what the program was given.

mod common;

use std::collections::BTreeMap;
use std::path::PathBuf;

use atomos_openraster::stack::{self, Composite, Layer, Node};
use atomos_openraster::{Content, Loaded, Notice};

use crate::common::{Decoded, decoded, loaded, photo, project};

/// The fixture `name`'s bytes.
fn fixture(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/interoperability")
        .join(name);
    std::fs::read(&path)
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)))
}

/// Every layer below `nodes` by its name.
fn by_name<'a, 'p>(nodes: &'a [Node<Content<'p>>]) -> BTreeMap<String, &'a Layer<Content<'p>>> {
    stack::layers(nodes)
        .into_iter()
        .map(|layer| (layer.properties.name.clone(), layer))
        .collect()
}

/// The pixel of `layer` at the canvas's `x`, `y`, transparent where the
/// layer does not reach.
fn on_canvas(layer: &Layer<Content<'_>>, picture: &Decoded, x: i64, y: i64) -> [u8; 4] {
    let (inside_x, inside_y) = (x - i64::from(layer.x), y - i64::from(layer.y));
    match (u32::try_from(inside_x), u32::try_from(inside_y)) {
        (Ok(inside_x), Ok(inside_y)) if inside_x < picture.width && inside_y < picture.height => {
            picture.at(inside_x, inside_y)
        }
        _ => [0; 4],
    }
}

/// Whether two pixels show the same: their alpha within `tolerance`, and
/// their colours, weighted by it, within `tolerance` too -- a program that
/// keeps premultiplied pixels rounds a faint pixel's colour.
fn alike(ours: [u8; 4], theirs: [u8; 4], tolerance: u32) -> bool {
    let weighted =
        |pixel: [u8; 4], channel: usize| u32::from(pixel[channel]) * u32::from(pixel[3]) / 255;
    u32::from(ours[3]).abs_diff(u32::from(theirs[3])) <= tolerance
        && (0..3)
            .all(|channel| weighted(ours, channel).abs_diff(weighted(theirs, channel)) <= tolerance)
}

/// Holds `theirs` -- a layer another program wrote of the sample's
/// `ours`, its canvas moved by `shift` -- to every pixel `ours` shows.
fn same_pixels(
    name: &str,
    ours: &Layer<Content<'_>>,
    theirs: &Layer<Content<'_>>,
    shift: (i64, i64),
    tolerance: u32,
) {
    let (ours_picture, theirs_picture) = (
        decoded(&ours.content.pixels),
        decoded(&theirs.content.pixels),
    );
    for y in 0..ours_picture.height {
        for x in 0..ours_picture.width {
            let shown = ours_picture.at(x, y);
            let canvas = (
                i64::from(ours.x) + i64::from(x),
                i64::from(ours.y) + i64::from(y),
            );
            let kept = on_canvas(
                theirs,
                &theirs_picture,
                canvas.0 + shift.0,
                canvas.1 + shift.1,
            );
            assert!(
                alike(shown, kept, tolerance),
                "{name} at {x}, {y}: {shown:?} written, {kept:?} read back"
            );
        }
    }
}

#[test]
fn mypaint_s_painting_reads_as_mypaint_painted_it() {
    let bytes = fixture("mypaint.ora");
    let read = loaded(&bytes);
    let stack = &read.project.stack;
    assert_eq!((stack.width, stack.height), (64, 48));
    let names: Vec<&str> = stack::layers(&stack.nodes)
        .iter()
        .map(|layer| layer.properties.name.as_str())
        .collect();
    assert_eq!(
        names,
        [
            "Layer",
            "Multiply",
            "Screen",
            "Hidden",
            "Gradient",
            "background"
        ]
    );
    let Node::Group(group) = &stack.nodes[2] else {
        panic!("the group third")
    };
    assert_eq!(
        (
            group.properties.name.as_str(),
            group.properties.opacity,
            group.isolated
        ),
        ("Caf\u{e9} group", 0.75, true)
    );
    let layers = by_name(&stack.nodes);
    let multiply = layers["Multiply"];
    assert_eq!(
        (multiply.properties.opacity, multiply.properties.composite),
        (0.5, Composite::Multiply)
    );
    assert_eq!(layers["Screen"].properties.composite, Composite::Screen);
    assert!(!layers["Hidden"].properties.visible);
    assert!(layers["Layer"].properties.selected);
    // What MyPaint painted where it painted it: the multiplied square at
    // 10, -5, the gradient over the canvas, the screened strip at 40, 30.
    let square = decoded(&multiply.content.pixels);
    for (x, y) in [(10, -5), (29, 14), (20, 0)] {
        assert_eq!(
            on_canvas(multiply, &square, x, y),
            [255, 200, 0, 255],
            "{x}, {y}"
        );
    }
    assert_eq!(on_canvas(multiply, &square, 30, 0)[3], 0);
    let gradient = decoded(&layers["Gradient"].content.pixels);
    for (x, y) in [(0, 0), (63, 47), (17, 9)] {
        let expected = photo(u32::try_from(x).expect("x"), u32::try_from(y).expect("y"));
        assert!(
            alike(on_canvas(layers["Gradient"], &gradient, x, y), expected, 1),
            "{x}, {y}"
        );
    }
    let strip = decoded(&layers["Screen"].content.pixels);
    assert!(alike(
        on_canvas(layers["Screen"], &strip, 40, 30),
        [0, 255, 0, 128],
        1
    ));
    assert!(
        layers
            .values()
            .all(|layer| layer.content.editable.is_none())
    );
    // MyPaint's own: its blend mode, its namespace's attributes and the
    // files only they refer to, said and passed over.
    let composite = |name: &str| Notice::Composite {
        name: name.to_owned(),
        word: "mypaint:spectral-wgm".to_owned(),
    };
    assert_eq!(
        read.notices,
        [
            composite("Layer"),
            composite("Caf\u{e9} group"),
            // Ten of MyPaint's namespace; and its blend mode on the root
            // stack, which composites over the background whatever it says.
            Notice::Attributes { count: 11 },
            Notice::Unreferenced { entries: 7 }
        ]
    );
}

#[test]
fn krita_s_export_reads_as_krita_wrote_it() {
    let bytes = fixture("krita.ora");
    let read = loaded(&bytes);
    let stack = &read.project.stack;
    assert_eq!((stack.width, stack.height), (64, 48));
    let layers = by_name(&stack.nodes);
    let names: Vec<&str> = stack::layers(&stack.nodes)
        .iter()
        .map(|layer| layer.properties.name.as_str())
        .collect();
    assert_eq!(
        names,
        [
            "Layer",
            "Multiply",
            "Screen",
            "Hidden",
            "Gradient",
            "background"
        ]
    );
    // Krita keeps an opacity in eight bits, and a layer as small as what it
    // shows: the square where MyPaint painted it.
    let multiply = layers["Multiply"];
    assert!((multiply.properties.opacity - 0.5).abs() <= 1.0 / 255.0);
    assert_eq!(
        (multiply.x, multiply.y, multiply.properties.composite),
        (10, -5, Composite::Multiply)
    );
    let square = decoded(&multiply.content.pixels);
    assert_eq!((square.width, square.height), (20, 20));
    assert_eq!(on_canvas(multiply, &square, 29, 14), [255, 200, 0, 255]);
    let screen = layers["Screen"];
    assert_eq!(
        (screen.x, screen.y, screen.properties.composite),
        (40, 30, Composite::Screen)
    );
    assert!(!layers["Hidden"].properties.visible);
    let gradient = decoded(&layers["Gradient"].content.pixels);
    assert!(alike(
        on_canvas(layers["Gradient"], &gradient, 17, 9),
        photo(17, 9),
        1
    ));
    assert_eq!(read.notices, []);
}

/// Holds `read`, the sample project another program opened and saved,
/// its canvas moved by `shift`, to the sample: every layer, its name,
/// visibility, blend mode, lock and opacity -- within an eight-bit step --
/// and its pixels within `tolerance`; what makes a layer editable is
/// atomos's alone, and gone.
fn sample_kept(read: &Loaded<'_>, shift: (i64, i64), tolerance: u32) {
    let sample = project();
    let ours = by_name(&sample.stack.nodes);
    let theirs = by_name(&read.project.stack.nodes);
    for (name, layer) in &ours {
        let kept = theirs.get(name).unwrap_or_else(|| panic!("{name} is kept"));
        let (written, back) = (&layer.properties, &kept.properties);
        assert_eq!(
            (written.visible, written.composite, written.edit_locked),
            (back.visible, back.composite, back.edit_locked),
            "{name}"
        );
        assert!(
            (written.opacity - back.opacity).abs() <= 1.0 / 255.0,
            "{name}: {} read back as {}",
            written.opacity,
            back.opacity
        );
        assert_eq!(kept.content.editable, None, "{name}");
        same_pixels(name, layer, kept, shift, tolerance);
    }
    let Node::Group(group) = &read.project.stack.nodes[1] else {
        panic!("the group second")
    };
    assert_eq!(group.properties.name, "Caf\u{e9} group");
    assert!((group.properties.opacity - 0.75).abs() <= 1.0 / 255.0);
}

#[test]
fn krita_opens_atomos_s_project_and_keeps_every_layer_as_atomos_showed_it() {
    let bytes = fixture("krita-from-atomos.ora");
    let read = loaded(&bytes);
    assert_eq!(
        (read.project.stack.width, read.project.stack.height),
        (64, 48)
    );
    assert_eq!(read.project.stack.resolution, project().stack.resolution);
    sample_kept(&read, (0, 0), 0);
    assert_eq!(read.notices, []);
}

#[test]
fn mypaint_opens_atomos_s_project_and_keeps_every_layer_as_atomos_showed_it() {
    let bytes = fixture("mypaint-from-atomos.ora");
    let read = loaded(&bytes);
    // MyPaint keeps no canvas of its own when it opens a file: it takes the
    // layers' extent, in its tiles of 64, which the hidden layer at -4
    // widens to the left -- every layer moved alike.
    let background = by_name(&read.project.stack.nodes)["Background"];
    let shift = (i64::from(background.x), i64::from(background.y));
    assert_eq!(shift, (64, 0));
    assert_eq!(
        (read.project.stack.width, read.project.stack.height),
        (128, 64)
    );
    assert!(
        by_name(&read.project.stack.nodes)["Caption"]
            .properties
            .selected
    );
    sample_kept(&read, shift, 1);
}
