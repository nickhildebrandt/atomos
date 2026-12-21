// SPDX-License-Identifier: GPL-3.0-or-later

//! Every adjustment rendered on the synthetic photograph and held to its
//! golden picture, one each, so that a change to a kernel shows as a
//! changed picture a reviewer looks at (`ATOMOS_BLESS=1` writes them).

mod common;

use atomos_image_viewer_model::curve::{Curve, Point};
use atomos_image_viewer_model::edit::{Band, Circle, Crop, Edit};
use atomos_image_viewer_model::geometry::Orientation;
use atomos_image_viewer_model::picture::Picture;

use common::golden::compare;
use common::photo::{PUPILS, source, whole};

/// The photograph's size in the goldens.
const SIZE: (u32, u32) = (96, 64);

/// The whole canvas of `edit` at `scale` on the photograph.
fn rendered(edit: &Edit, scale: f64) -> Picture {
    whole(&source(SIZE.0, SIZE.1), edit, scale)
}

fn point(x: f32, y: f32) -> Point {
    Point { x, y }
}

/// `change` made to the neutral edit.
fn with(change: &dyn Fn(&mut Edit)) -> Edit {
    let mut edit = Edit::default();
    change(&mut edit);
    edit
}

/// Every adjustment of the slice, by the name of its golden.
fn adjustments() -> Vec<(&'static str, Edit)> {
    let mut all = light_and_colour();
    all.extend(framing_and_detail());
    all.push(("combined", combined()));
    all
}

/// The adjustments of the light, the white balance, the curves and the
/// colour.
fn light_and_colour() -> Vec<(&'static str, Edit)> {
    vec![
        ("neutral", Edit::default()),
        ("exposure-up", with(&|edit| edit.light.exposure = 1.0)),
        ("exposure-down", with(&|edit| edit.light.exposure = -1.0)),
        ("contrast", with(&|edit| edit.light.contrast = 0.7)),
        ("highlights", with(&|edit| edit.light.highlights = -0.9)),
        ("shadows", with(&|edit| edit.light.shadows = 0.9)),
        ("whites", with(&|edit| edit.light.whites = 0.6)),
        ("blacks", with(&|edit| edit.light.blacks = -0.6)),
        (
            "temperature",
            with(&|edit| edit.white_balance.temperature = 0.7),
        ),
        ("tint", with(&|edit| edit.white_balance.tint = 0.7)),
        (
            "curve-master",
            with(&|edit| {
                edit.curves.master = Curve::new(&[
                    point(0.0, 0.0),
                    point(0.25, 0.18),
                    point(0.75, 0.85),
                    point(1.0, 1.0),
                ])
                .expect("an S curve");
            }),
        ),
        (
            "curve-red",
            with(&|edit| {
                edit.curves.red =
                    Curve::new(&[point(0.0, 0.1), point(1.0, 0.8)]).expect("a red curve");
            }),
        ),
        (
            "saturation-grey",
            with(&|edit| edit.colour.saturation = -1.0),
        ),
        ("saturation", with(&|edit| edit.colour.saturation = 0.6)),
        ("vibrance", with(&|edit| edit.colour.vibrance = 0.9)),
        (
            "mix-blue-hue",
            with(&|edit| edit.mix[Band::Blue.place()].hue = 0.9),
        ),
        (
            "mix-red-saturation",
            with(&|edit| edit.mix[Band::Red.place()].saturation = -0.9),
        ),
        (
            "mix-green-luminance",
            with(&|edit| edit.mix[Band::Green.place()].luminance = 0.9),
        ),
    ]
}

/// The adjustments of the effects, the detail and the framing.
fn framing_and_detail() -> Vec<(&'static str, Edit)> {
    vec![
        ("vignette-dark", with(&|edit| edit.vignette.amount = -0.8)),
        (
            "vignette-light-round",
            with(&|edit| {
                edit.vignette.amount = 0.6;
                edit.vignette.roundness = 1.0;
                edit.vignette.midpoint = 0.4;
            }),
        ),
        (
            "sharpen",
            with(&|edit| {
                edit.sharpening.amount = 1.5;
                edit.sharpening.radius = 1.0;
            }),
        ),
        (
            "noise-reduction",
            with(&|edit| {
                edit.noise.luminance = 1.0;
                edit.noise.colour = 1.0;
            }),
        ),
        (
            "red-eye",
            with(&|edit| {
                edit.red_eye = PUPILS
                    .iter()
                    .map(|&(x, y, radius)| Circle {
                        x,
                        y,
                        radius: radius * 1.3,
                    })
                    .collect();
            }),
        ),
        (
            "crop",
            with(&|edit| {
                edit.framing.crop = Some(Crop {
                    x: 0.1,
                    y: 0.1,
                    width: 0.5,
                    height: 0.6,
                });
            }),
        ),
        ("straighten", with(&|edit| edit.framing.straighten = 8.0)),
        (
            "rotate-right",
            with(&|edit| edit.framing.orientation = Orientation::UPRIGHT.turned_right()),
        ),
        (
            "flip",
            with(&|edit| {
                edit.framing.orientation = Orientation::UPRIGHT.flipped_horizontally();
            }),
        ),
        (
            "perspective",
            with(&|edit| {
                edit.framing.perspective = [
                    point(0.1, 0.0),
                    point(0.9, 0.05),
                    point(1.0, 1.0),
                    point(0.0, 0.95),
                ];
            }),
        ),
        (
            "resize-down",
            with(&|edit| edit.framing.size = Some((48, 32))),
        ),
        (
            "resize-up",
            with(&|edit| edit.framing.size = Some((150, 100))),
        ),
    ]
}

/// Every step at once, as a person might leave a photo.
fn combined() -> Edit {
    let mut edit = Edit::default();
    edit.framing.straighten = -3.0;
    edit.framing.crop = Some(Crop {
        x: 0.05,
        y: 0.05,
        width: 0.85,
        height: 0.9,
    });
    edit.noise.luminance = 0.5;
    edit.white_balance.temperature = 0.2;
    edit.light.exposure = 0.3;
    edit.light.contrast = 0.3;
    edit.light.highlights = -0.4;
    edit.light.shadows = 0.4;
    edit.colour.vibrance = 0.4;
    edit.mix[Band::Aqua.place()].hue = -0.5;
    edit.sharpening.amount = 0.8;
    edit.vignette.amount = -0.4;
    edit
}

#[test]
fn every_adjustment_matches_its_golden_picture() {
    let adjustments = adjustments();
    let mut names: Vec<&str> = adjustments.iter().map(|(name, _)| *name).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), adjustments.len(), "each golden named once");
    for (name, edit) in &adjustments {
        compare("adjustments", name, &rendered(edit, 1.0));
    }
}

#[test]
fn every_adjustment_changes_the_picture_but_the_neutral_one() {
    let original = rendered(&Edit::default(), 1.0);
    for (name, edit) in adjustments().iter().skip(1) {
        assert_ne!(&rendered(edit, 1.0), &original, "{name} changes nothing");
    }
}

#[test]
fn the_proxy_of_the_combined_edit_matches_its_golden_picture() {
    compare("adjustments", "combined-proxy", &rendered(&combined(), 0.5));
}
