// SPDX-License-Identifier: GPL-3.0-or-later

//! Every adjustment rendered on the synthetic photograph and held to its
//! golden picture, one each, so that a change to a kernel shows as a
//! changed picture a reviewer looks at (`ATOMOS_BLESS=1` writes them).

mod common;

use atomos_image_viewer_model::curve::{Curve, Point};
use atomos_image_viewer_model::edit::{Band, Circle, Crop, Edit};
use atomos_image_viewer_model::geometry::Orientation;
use atomos_image_viewer_model::picture::Picture;
use atomos_image_viewer_model::style::{Applied, Builtin};

use common::photo::{PUPILS, source, whole};
use common::{golden, png};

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
    all.extend(styles());
    all.push(("combined", combined()));
    all
}

/// Each built-in style laid over whole, and one at half its intensity.
fn styles() -> Vec<(&'static str, Edit)> {
    let laid = |builtin: Builtin, intensity: f32| {
        with(&|edit| {
            edit.style = Some(Applied {
                style: builtin.style(),
                intensity,
            });
        })
    };
    vec![
        ("style-vivid", laid(Builtin::Vivid, 1.0)),
        ("style-warm", laid(Builtin::Warm, 1.0)),
        ("style-cool", laid(Builtin::Cool, 1.0)),
        ("style-dramatic", laid(Builtin::Dramatic, 1.0)),
        ("style-matte", laid(Builtin::Matte, 1.0)),
        ("style-vintage", laid(Builtin::Vintage, 1.0)),
        ("style-mono", laid(Builtin::Mono, 1.0)),
        ("style-noir", laid(Builtin::Noir, 1.0)),
        ("style-dramatic-half", laid(Builtin::Dramatic, 0.5)),
    ]
}

/// The adjustments of the light, the white balance, the curves and the
/// colour.
fn light_and_colour() -> Vec<(&'static str, Edit)> {
    vec![
        ("neutral", Edit::default()),
        ("auto", with(&|edit| edit.adjustments.auto = 1.0)),
        (
            "exposure-up",
            with(&|edit| edit.adjustments.light.exposure = 1.0),
        ),
        (
            "exposure-down",
            with(&|edit| edit.adjustments.light.exposure = -1.0),
        ),
        (
            "contrast",
            with(&|edit| edit.adjustments.light.contrast = 0.7),
        ),
        (
            "highlights",
            with(&|edit| edit.adjustments.light.highlights = -0.9),
        ),
        (
            "shadows",
            with(&|edit| edit.adjustments.light.shadows = 0.9),
        ),
        ("whites", with(&|edit| edit.adjustments.light.whites = 0.6)),
        ("blacks", with(&|edit| edit.adjustments.light.blacks = -0.6)),
        (
            "temperature",
            with(&|edit| edit.adjustments.white_balance.temperature = 0.7),
        ),
        (
            "tint",
            with(&|edit| edit.adjustments.white_balance.tint = 0.7),
        ),
        (
            "curve-master",
            with(&|edit| {
                edit.adjustments.curves.master = Curve::new(&[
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
                edit.adjustments.curves.red =
                    Curve::new(&[point(0.0, 0.1), point(1.0, 0.8)]).expect("a red curve");
            }),
        ),
        (
            "saturation-grey",
            with(&|edit| edit.adjustments.colour.saturation = -1.0),
        ),
        (
            "saturation",
            with(&|edit| edit.adjustments.colour.saturation = 0.6),
        ),
        (
            "vibrance",
            with(&|edit| edit.adjustments.colour.vibrance = 0.9),
        ),
        (
            "mix-blue-hue",
            with(&|edit| edit.adjustments.mix[Band::Blue.place()].hue = 0.9),
        ),
        (
            "mix-red-saturation",
            with(&|edit| edit.adjustments.mix[Band::Red.place()].saturation = -0.9),
        ),
        (
            "mix-green-luminance",
            with(&|edit| edit.adjustments.mix[Band::Green.place()].luminance = 0.9),
        ),
    ]
}

/// The adjustments of the effects, the detail and the framing.
fn framing_and_detail() -> Vec<(&'static str, Edit)> {
    vec![
        (
            "vignette-dark",
            with(&|edit| edit.adjustments.vignette.amount = -0.8),
        ),
        (
            "vignette-light-round",
            with(&|edit| {
                edit.adjustments.vignette.amount = 0.6;
                edit.adjustments.vignette.roundness = 1.0;
                edit.adjustments.vignette.midpoint = 0.4;
            }),
        ),
        (
            "sharpen",
            with(&|edit| {
                edit.adjustments.sharpening.amount = 1.5;
                edit.adjustments.sharpening.radius = 1.0;
            }),
        ),
        (
            "noise-reduction",
            with(&|edit| {
                edit.adjustments.noise.luminance = 1.0;
                edit.adjustments.noise.colour = 1.0;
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
    edit.adjustments.noise.luminance = 0.5;
    edit.adjustments.white_balance.temperature = 0.2;
    edit.adjustments.light.exposure = 0.3;
    edit.adjustments.light.contrast = 0.3;
    edit.adjustments.light.highlights = -0.4;
    edit.adjustments.light.shadows = 0.4;
    edit.adjustments.colour.vibrance = 0.4;
    edit.adjustments.mix[Band::Aqua.place()].hue = -0.5;
    edit.adjustments.sharpening.amount = 0.8;
    edit.adjustments.vignette.amount = -0.4;
    edit
}

#[test]
fn every_adjustment_matches_its_golden_picture() {
    let adjustments = adjustments();
    let mut names: Vec<&str> = adjustments.iter().map(|(name, _)| *name).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), adjustments.len(), "each golden named once");
    assert_eq!(
        adjustments
            .iter()
            .filter(|(name, _)| name.starts_with("style-"))
            .count(),
        Builtin::ALL.len() + 1,
        "every built-in style has its golden"
    );
    for (name, edit) in &adjustments {
        let picture = rendered(edit, 1.0);
        atomos_testkit::golden::held_by(
            golden::path("adjustments", name),
            png::written(&picture),
            |kept| Some(golden::judged(&picture, kept)),
        );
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
    let picture = rendered(&combined(), 0.5);
    atomos_testkit::golden::held_by(
        golden::path("adjustments", "combined-proxy"),
        png::written(&picture),
        |kept| Some(golden::judged(&picture, kept)),
    );
}
