// SPDX-License-Identifier: GPL-3.0-or-later

//! The time of each adjustment at 24 megapixels, on the CPU, as the
//! brief and the research's E12 ask: the whole canvas rendered in stripes
//! of 256 rows on one, four and sixteen threads -- the export's path --
//! and the proxy of a 2560-pixel-wide screen on one and four, cold and
//! with the sampled planes kept, which is a slider's drag. A second
//! measurement times a slider's drag alone in the processor time of the
//! threads that render it, which another program's load on the machine
//! does not lengthen as it does the wall clock's. Measurements, run by
//! hand on a quiet machine; they assert only that each render succeeds.

mod common;

use std::time::{Duration, Instant};

use atomos_image_viewer_model::curve::{Curve, Point};
use atomos_image_viewer_model::edit::{Band, Circle, Crop, Edit};
use atomos_image_viewer_model::picture::Rectangle;
use atomos_image_viewer_model::pipeline::{Renderer, Source};
use atomos_metadata::Orientation;
use atomos_metadata::allowed::Record;
use atomos_statistics::Sample;

use common::photo::{PUPILS, photo};

/// The runs of each case; the median is reported.
const RUNS: usize = 5;

/// The rows of an export's stripe.
const STRIPE: u32 = 256;

/// The median time of `RUNS` runs of `body`.
fn median(mut body: impl FnMut()) -> Duration {
    let times: Vec<Duration> = (0..RUNS)
        .map(|_| {
            let start = Instant::now();
            body();
            start.elapsed()
        })
        .collect();
    median_of(&times)
}

/// The median of `times`, by the one definition of a median
/// ([`Sample::median`]), to the nanosecond.
fn median_of(times: &[Duration]) -> Duration {
    let nanoseconds: Vec<i64> = times
        .iter()
        .map(|time| i64::try_from(time.as_nanos()).expect("nanoseconds within i64"))
        .collect();
    let median = Sample::of_integers(&nanoseconds)
        .expect("a time or more")
        .median_rounded();
    Duration::from_nanos(u64::try_from(median).expect("a time no less than nought"))
}

/// The processor time the calling thread has run, from the scheduler's
/// count (`/proc/thread-self/schedstat`, its first field, in
/// nanoseconds). The count of a running thread is brought up to date at
/// each tick and each switch only, so a reading is a tick behind at most:
/// a drag's frames are timed in batches long enough to make that small.
fn thread_time() -> Duration {
    let text =
        std::fs::read_to_string("/proc/thread-self/schedstat").expect("the scheduler's count");
    let nanoseconds = text
        .split_whitespace()
        .next()
        .and_then(|field| field.parse().ok())
        .expect("a count of nanoseconds");
    Duration::from_nanos(nanoseconds)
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
        (
            "exposure",
            with(&|edit| edit.adjustments.light.exposure = 0.7),
        ),
        (
            "light (all six)",
            with(&|edit| {
                edit.adjustments.light.contrast = 0.3;
                edit.adjustments.light.highlights = -0.4;
                edit.adjustments.light.shadows = 0.4;
            }),
        ),
        (
            "white balance",
            with(&|edit| edit.adjustments.white_balance.temperature = 0.4),
        ),
        (
            "curves",
            with(&|edit| {
                edit.adjustments.curves.master = Curve::new(&[
                    Point { x: 0.0, y: 0.0 },
                    Point { x: 0.3, y: 0.25 },
                    Point { x: 1.0, y: 1.0 },
                ])
                .expect("a curve");
            }),
        ),
        (
            "saturation",
            with(&|edit| edit.adjustments.colour.saturation = 0.3),
        ),
        (
            "vibrance",
            with(&|edit| edit.adjustments.colour.vibrance = 0.5),
        ),
        (
            "colour mix",
            with(&|edit| edit.adjustments.mix[Band::Blue.place()].hue = 0.4),
        ),
        (
            "vignette",
            with(&|edit| edit.adjustments.vignette.amount = -0.5),
        ),
        (
            "sharpen",
            with(&|edit| edit.adjustments.sharpening.amount = 1.0),
        ),
        (
            "noise reduction",
            with(&|edit| edit.adjustments.noise.luminance = 0.6),
        ),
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

/// The batches of a drag's frames; the median batch is reported.
const BATCHES: usize = 7;

/// The wall time a batch of frames lasts at least: a reading's tick of
/// 4 ms is under one per cent of it.
const BATCH: Duration = Duration::from_millis(400);

/// Each slider of the steps after the kept planes, moved alone, and all
/// of the colour step's at once.
fn drags() -> Vec<(&'static str, Edit)> {
    let with = |change: &dyn Fn(&mut Edit)| {
        let mut edit = Edit::default();
        change(&mut edit);
        edit
    };
    vec![
        ("none (the decoding and the encoding)", Edit::default()),
        (
            "exposure",
            with(&|edit| edit.adjustments.light.exposure = 0.7),
        ),
        (
            "white balance",
            with(&|edit| edit.adjustments.white_balance.temperature = 0.4),
        ),
        (
            "saturation",
            with(&|edit| edit.adjustments.colour.saturation = 0.3),
        ),
        (
            "vibrance",
            with(&|edit| edit.adjustments.colour.vibrance = 0.5),
        ),
        (
            "colour mix",
            with(&|edit| edit.adjustments.mix[Band::Blue.place()].hue = 0.4),
        ),
        (
            "tone and every colour slider",
            with(&|edit| {
                edit.adjustments.light.exposure = 0.7;
                edit.adjustments.light.contrast = 0.3;
                edit.adjustments.colour.saturation = 0.3;
                edit.adjustments.colour.vibrance = 0.5;
                edit.adjustments.mix[Band::Blue.place()].hue = 0.4;
                edit.adjustments.mix[Band::Orange.place()].saturation = -0.3;
            }),
        ),
        (
            "sharpen",
            with(&|edit| edit.adjustments.sharpening.amount = 1.0),
        ),
        (
            "vignette",
            with(&|edit| edit.adjustments.vignette.amount = -0.5),
        ),
    ]
}

/// `frame` cut into the parts of `stripes`, top to bottom.
fn parts<'a>(frame: &'a mut [u8], stripes: &[Rectangle]) -> Vec<&'a mut [u8]> {
    let mut parts = Vec::new();
    let mut rest = frame;
    for stripe in stripes {
        let (part, after) = rest.split_at_mut(stripe.area() * 4);
        parts.push(part);
        rest = after;
    }
    parts
}

/// The processor time and wall time of one frame of `edit`'s drag:
/// `proxy` at `scale` in as many stripes as `threads`, each thread
/// keeping its stripe's planes in a renderer of its own and writing into
/// its part of one frame's memory, as the program runs a drag. Each
/// thread renders the same number of frames in each of [`BATCHES`]
/// batches of at least [`BATCH`]; a batch's time is the mean frame's, the
/// processor time the busiest thread's. The median of the batches'
/// processor times is returned, and the median of their wall times.
fn drag(
    source: &Source,
    edit: &Edit,
    proxy: Rectangle,
    scale: f64,
    threads: u32,
) -> (Duration, Duration) {
    let rows = proxy.height.div_ceil(threads);
    let stripes = proxy.stripes(rows);
    let mut frame = vec![0_u8; proxy.area() * 4];
    let mut renderers: Vec<Renderer> = stripes.iter().map(|_| Renderer::default()).collect();
    for ((renderer, stripe), part) in renderers
        .iter_mut()
        .zip(&stripes)
        .zip(parts(&mut frame, &stripes))
    {
        renderer
            .render_into(source, edit, *stripe, scale, part)
            .expect("a stripe");
    }
    // As many frames a batch as one frame on one thread fits into it.
    let started = Instant::now();
    renderers[0]
        .render_into(
            source,
            edit,
            stripes[0],
            scale,
            parts(&mut frame, &stripes).swap_remove(0),
        )
        .expect("a stripe");
    let frames = u32::try_from(BATCH.as_nanos() / started.elapsed().as_nanos().max(1))
        .expect("a count")
        .max(1);
    let (processor, wall): (Vec<Duration>, Vec<Duration>) = (0..BATCHES)
        .map(|_| {
            let wall = Instant::now();
            let processor = std::thread::scope(|scope| {
                let workers: Vec<_> = renderers
                    .iter_mut()
                    .zip(&stripes)
                    .zip(parts(&mut frame, &stripes))
                    .map(|((renderer, stripe), part)| {
                        scope.spawn(move || {
                            let started = thread_time();
                            for _ in 0..frames {
                                renderer
                                    .render_into(source, edit, *stripe, scale, part)
                                    .expect("a stripe");
                            }
                            thread_time().saturating_sub(started)
                        })
                    })
                    .collect();
                workers
                    .into_iter()
                    .map(|worker| worker.join().expect("a thread"))
                    .max()
                    .expect("a thread")
            });
            (processor / frames, wall.elapsed() / frames)
        })
        .unzip();
    (median_of(&processor), median_of(&wall))
}

#[test]
#[ignore = "a measurement: run it with --ignored when a kernel changes, on a quiet machine"]
fn a_slider_drag_is_timed_in_the_processor_time_of_its_threads() {
    let source = Source::new(photo(6000, 4000), &Record::default());
    let ms = |time: Duration| format!("{:.1} ms", time.as_secs_f64() * 1000.0);
    println!(
        "| Slider | proxy 2560, 1 thread | 4 threads (busiest thread) | wall | drag proxy 1280, 1 thread | 2 threads (busiest thread) |"
    );
    println!("|---|---|---|---|---|---|");
    for (name, edit) in drags() {
        let layout = source.layout(&edit).expect("a layout");
        let scale = 2560.0 / f64::from(layout.width());
        let (width, height) = layout.size_at(scale).expect("a proxy");
        let proxy = Rectangle::whole(width, height);
        let one = drag(&source, &edit, proxy, scale, 1);
        let four = drag(&source, &edit, proxy, scale, 4);
        let half = scale / 2.0;
        let (width, height) = layout.size_at(half).expect("a drag proxy");
        let small = Rectangle::whole(width, height);
        let small_one = drag(&source, &edit, small, half, 1);
        let small_two = drag(&source, &edit, small, half, 2);
        println!(
            "| {name} | {} | {} | {} | {} | {} |",
            ms(one.0),
            ms(four.0),
            ms(four.1),
            ms(small_one.0),
            ms(small_two.0)
        );
    }
}
