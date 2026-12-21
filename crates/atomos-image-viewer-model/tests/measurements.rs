// SPDX-License-Identifier: GPL-3.0-or-later

//! The time of each adjustment at 24 megapixels, on the CPU, as the
//! brief and the research's E12 ask: the whole canvas rendered in stripes
//! of 256 rows on one, four and sixteen threads -- the export's path --
//! and the proxy of a 2560-pixel-wide screen on one and four, cold and
//! with the sampled planes kept, which is a slider's drag. A measurement,
//! run by hand on a quiet machine; it asserts only that each render
//! succeeds.

mod common;

use std::time::{Duration, Instant};

use atomos_image_viewer_model::curve::{Curve, Point};
use atomos_image_viewer_model::edit::{Band, Circle, Crop, Edit};
use atomos_image_viewer_model::geometry::Orientation;
use atomos_image_viewer_model::metadata::Record;
use atomos_image_viewer_model::picture::Rectangle;
use atomos_image_viewer_model::pipeline::{Renderer, Source};

use common::photo::{PUPILS, photo};

/// The runs of each case; the median is reported.
const RUNS: usize = 5;

/// The rows of an export's stripe.
const STRIPE: u32 = 256;

/// The median time of `RUNS` runs of `body`.
fn median(mut body: impl FnMut()) -> Duration {
    let mut times: Vec<Duration> = (0..RUNS)
        .map(|_| {
            let start = Instant::now();
            body();
            start.elapsed()
        })
        .collect();
    times.sort_unstable();
    times[RUNS / 2]
}

/// `region` of `edit` at `scale` rendered in stripes on `threads`
/// threads, each with a renderer of its own, as the program runs it.
fn threaded(source: &Source, edit: &Edit, region: Rectangle, scale: f64, threads: usize) {
    let stripes = region.stripes(STRIPE);
    std::thread::scope(|scope| {
        for thread in 0..threads {
            let stripes = &stripes;
            scope.spawn(move || {
                let mut renderer = Renderer::default();
                for stripe in stripes.iter().skip(thread).step_by(threads) {
                    renderer
                        .render(source, edit, *stripe, scale)
                        .expect("a stripe");
                }
            });
        }
    });
}

/// Every adjustment of the slice, alone.
fn cases() -> Vec<(&'static str, Edit)> {
    let with = |change: &dyn Fn(&mut Edit)| {
        let mut edit = Edit::default();
        change(&mut edit);
        edit
    };
    vec![
        ("none (sampling)", Edit::default()),
        ("exposure", with(&|edit| edit.light.exposure = 0.7)),
        (
            "light (all six)",
            with(&|edit| {
                edit.light.contrast = 0.3;
                edit.light.highlights = -0.4;
                edit.light.shadows = 0.4;
            }),
        ),
        (
            "white balance",
            with(&|edit| edit.white_balance.temperature = 0.4),
        ),
        (
            "curves",
            with(&|edit| {
                edit.curves.master = Curve::new(&[
                    Point { x: 0.0, y: 0.0 },
                    Point { x: 0.3, y: 0.25 },
                    Point { x: 1.0, y: 1.0 },
                ])
                .expect("a curve");
            }),
        ),
        ("saturation", with(&|edit| edit.colour.saturation = 0.3)),
        ("vibrance", with(&|edit| edit.colour.vibrance = 0.5)),
        (
            "colour mix",
            with(&|edit| edit.mix[Band::Blue.place()].hue = 0.4),
        ),
        ("vignette", with(&|edit| edit.vignette.amount = -0.5)),
        ("sharpen", with(&|edit| edit.sharpening.amount = 1.0)),
        ("noise reduction", with(&|edit| edit.noise.luminance = 0.6)),
        (
            "red-eye",
            with(&|edit| {
                edit.red_eye = PUPILS
                    .iter()
                    .map(|&(x, y, radius)| Circle { x, y, radius })
                    .collect();
            }),
        ),
        (
            "crop and straighten",
            with(&|edit| {
                edit.framing.straighten = 3.7;
                edit.framing.crop = Some(Crop {
                    x: 0.1,
                    y: 0.1,
                    width: 0.8,
                    height: 0.8,
                });
            }),
        ),
        (
            "rotate",
            with(&|edit| edit.framing.orientation = Orientation::UPRIGHT.turned_right()),
        ),
        (
            "perspective",
            with(&|edit| {
                edit.framing.perspective[0] = Point { x: 0.05, y: 0.02 };
                edit.framing.perspective[2] = Point { x: 0.97, y: 0.95 };
            }),
        ),
        (
            "resize to 12 MP",
            with(&|edit| edit.framing.size = Some((4243, 2828))),
        ),
    ]
}

#[test]
#[ignore = "a measurement: run it with --ignored when a kernel changes, on a quiet machine"]
fn every_adjustment_is_timed_at_24_megapixels() {
    let photograph = photo(6000, 4000);
    let started = Instant::now();
    let source = Source::new(photograph, &Record::default());
    println!(
        "The source made -- its halved levels and its noise estimated: {:.1} ms",
        started.elapsed().as_secs_f64() * 1e3
    );
    let proxy_scale = 2560.0 / 6000.0;
    println!(
        "| Adjustment | 24 MP, 1 thread | 4 threads | 16 threads | proxy, 1 thread | 4 threads | proxy kept, 1 thread |"
    );
    println!("|---|---|---|---|---|---|---|");
    for (name, edit) in cases() {
        let layout = source.layout(&edit).expect("a layout");
        let whole = Rectangle::whole(layout.width(), layout.height());
        let (width, height) = layout.size_at(proxy_scale).expect("a proxy");
        let proxy = Rectangle::whole(width, height);
        let full =
            [1, 4, 16].map(|threads| median(|| threaded(&source, &edit, whole, 1.0, threads)));
        let small =
            [1, 4].map(|threads| median(|| threaded(&source, &edit, proxy, proxy_scale, threads)));
        let mut renderer = Renderer::default();
        renderer
            .render(&source, &edit, proxy, proxy_scale)
            .expect("a proxy");
        let kept = median(|| {
            renderer
                .render(&source, &edit, proxy, proxy_scale)
                .expect("a proxy");
        });
        let ms = |time: Duration| format!("{:.1} ms", time.as_secs_f64() * 1000.0);
        println!(
            "| {name} | {} | {} | {} | {} | {} | {} |",
            ms(full[0]),
            ms(full[1]),
            ms(full[2]),
            ms(small[0]),
            ms(small[1]),
            ms(kept)
        );
    }
}
