// SPDX-License-Identifier: Apache-2.0

//! The rasteriser's measurements (roadmap M22.191): the address space each
//! thread of the pool adds to the process -- glibc's arena of its own, its
//! stack and its blocks -- against the limit a helper's `RLIMIT_AS` sets,
//! and a tile's time and least budget of bytes at 96, 192 and 600 dots an
//! inch (measurement 0362). Each is ignored, a measurement (§5d rule 33),
//! and run alone in a release build.

mod common;

use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{Duration, Instant};

use atomos_budget::{Budget, Limits, Store};
use atomos_error::said;
use atomos_paint::kurbo::{Affine, BezPath, Circle, Rect, Shape as _};
use atomos_paint::list::colour::ColourSpace;
use atomos_paint::list::glyph::{Glyph, GlyphRun, Rendering};
use atomos_paint::list::image::Image;
use atomos_paint::list::paint::{Extend, Geometry, Gradient, Paint};
use atomos_paint::list::stroke::Stroke;
use atomos_paint::list::{Blend, DisplayList, FillRule, Item, Kind};
use atomos_paint::pool::Pool;
use atomos_paint::raster::{BLOCK, Precision, Rasteriser, Region, Request};
use atomos_resample::{Layout, Raster};
use atomos_statistics::Sample;

use common::{Boxes, Pixels, filled, group, item, list, onto, rgb};

/// The bytes of one heap glibc reserves for an arena of a thread's own on
/// a 64-bit machine: twice `DEFAULT_MMAP_THRESHOLD_MAX`, 32 MiB.
const ARENA_HEAP: u64 = 64 << 20;

/// The stack the standard library gives a thread it spawns.
const THREAD_STACK: u64 = 2 << 20;

/// The width and height of a US Letter page in points.
const PAGE: (f64, f64) = (612.0, 792.0);

/// The runs a tile is timed over.
const RUNS: usize = 21;

/// A page as busy as a page of text with figures: forty lines of eighty
/// glyphs, a ruled table, a gradient band, a photograph and a group that
/// multiplies a highlight over the text.
#[expect(
    clippy::too_many_lines,
    reason = "one page of every kind of item, read best whole"
)]
fn page() -> DisplayList {
    let mut items: Vec<Item> = Vec::new();
    items.push(filled(
        Rect::new(0.0, 0.0, PAGE.0, PAGE.1),
        rgb(1.0, 1.0, 1.0),
    ));
    let font = Arc::new(Boxes::default());
    for line in 0..40_u32 {
        let baseline = 72.0 + f64::from(line) * 16.0;
        let glyphs = (0..80_u32)
            .map(|index| Glyph {
                id: 1 + index % 60,
                transform: Affine::new([
                    10.0,
                    0.0,
                    0.0,
                    10.0,
                    54.0 + f64::from(index) * 6.3,
                    baseline,
                ]),
                text: Arc::from("o"),
                bounds: Rect::new(
                    54.0 + f64::from(index) * 6.3,
                    baseline,
                    60.3 + f64::from(index) * 6.3,
                    baseline + 10.0,
                ),
            })
            .collect();
        items.push(item(
            Kind::Glyphs(GlyphRun {
                font: font.clone(),
                glyphs,
                rendering: Rendering {
                    fill: Some(Paint::Solid(rgb(0.0, 0.0, 0.0))),
                    stroke: None,
                },
            }),
            u64::from(line),
        ));
    }
    for rule in 0..12_u32 {
        let mut path = BezPath::new();
        let y = 400.0 + f64::from(rule) * 12.0;
        path.move_to((54.0, y));
        path.line_to((558.0, y));
        items.push(item(
            Kind::Stroke {
                path,
                stroke: Stroke {
                    width: 0.5,
                    ..Stroke::default()
                },
                paint: Paint::Solid(rgb(0.2, 0.2, 0.2)),
                transform: Affine::IDENTITY,
            },
            100 + u64::from(rule),
        ));
    }
    items.push(item(
        Kind::Fill {
            path: Rect::new(54.0, 560.0, 558.0, 600.0).to_path(0.1),
            rule: FillRule::NonZero,
            paint: Paint::Gradient(Gradient {
                geometry: Geometry::Linear {
                    start: (54.0, 0.0).into(),
                    end: (558.0, 0.0).into(),
                },
                stops: vec![(0.0, rgb(0.1, 0.3, 0.8)), (1.0, rgb(0.9, 0.6, 0.1))],
                extend: Extend::Pad,
                transform: Affine::IDENTITY,
            }),
            transform: Affine::IDENTITY,
        },
        200,
    ));
    let pixels = (0..256 * 192)
        .flat_map(|at: u32| [at.to_le_bytes()[0], at.to_le_bytes()[1], 96, 255])
        .collect();
    items.push(item(
        Kind::Image(Image {
            source: Pixels::new(
                201,
                Raster {
                    width: 256,
                    height: 192,
                    layout: Layout::R8g8b8a8,
                    pixels,
                },
            ),
            space: ColourSpace::Rgb,
            transform: onto(Rect::new(306.0, 610.0, 558.0, 750.0)),
            interpolate: true,
            stencil: None,
        }),
        201,
    ));
    items.push(item(
        Kind::Group(group(
            vec![item(
                Kind::Fill {
                    path: Circle::new((200.0, 200.0), 80.0).to_path(0.1),
                    rule: FillRule::NonZero,
                    paint: Paint::Solid(rgb(1.0, 0.9, 0.2)),
                    transform: Affine::IDENTITY,
                },
                202,
            )],
            Blend::Multiply,
            true,
            false,
        )),
        202,
    ));
    list(items)
}

/// A request for the tile of `BLOCK` pixels whose top left is at `(x,
/// y)`, of the page at `dpi` dots an inch.
fn tile(dpi: f64, x: i32, y: i32) -> Request {
    Request {
        transform: Affine::scale(dpi / 72.0),
        region: Region {
            x,
            y,
            width: BLOCK,
            height: BLOCK,
        },
        background: [1.0, 1.0, 1.0, 1.0],
        precision: Precision::Eight,
    }
}

/// A rasteriser whose budget has `bytes` bytes, with an empty store.
fn rasteriser(bytes: u64) -> Rasteriser {
    let budget = Budget::new(Limits {
        bytes,
        work: 1 << 40,
    });
    Rasteriser::new(budget.clone(), Store::new(&budget))
}

/// The field `name` of `/proc/self/status`, in bytes.
fn status(name: &str) -> u64 {
    let status = std::fs::read_to_string("/proc/self/status")
        .unwrap_or_else(|error| panic!("/proc/self/status: {}", said(&error)));
    status
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
        .and_then(|value| value.trim().strip_suffix(" kB")?.parse::<u64>().ok())
        .map_or_else(|| panic!("no {name} in /proc/self/status"), |kib| kib << 10)
}

/// Measurement of the pool's address space: for one to sixteen threads,
/// what the process's address space grew by while they drew a page of
/// sixty-four blocks. glibc gives each thread that allocates an arena of
/// its own, up to eight for each processor, and reserves a heap of
/// [`ARENA_HEAP`] for it, which `RLIMIT_AS` counts whole though little of
/// it is touched; run with `GLIBC_TUNABLES=glibc.malloc.arena_max=1` too,
/// to see the threads share the main arena.
#[test]
#[ignore = "a measurement: run it with --ignored when measurement 0362 is taken again, alone, in a release build"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn the_address_space_each_thread_of_the_pool_adds() {
    let page = page();
    let pages: Vec<(&DisplayList, Request)> = (0..8)
        .flat_map(|row| (0..8).map(move |column| tile(192.0, column * 256, row * 256)))
        .map(|request| (&page, request))
        .collect();
    let rasteriser = rasteriser(1 << 32);
    // The main thread's arena and the page's store, made before measuring.
    let first = Pool::new(NonZeroUsize::MIN).draw(&rasteriser, &pages);
    assert!(first.iter().all(Result::is_ok), "the page draws");
    let before = status("VmSize");
    let mut grown = 0;
    for threads in [1, 2, 4, 8, 16] {
        let pool = Pool::new(NonZeroUsize::new(threads).unwrap_or(NonZeroUsize::MIN));
        let tiles = pool.draw(&rasteriser, &pages);
        assert!(tiles.iter().all(Result::is_ok), "the page draws");
        grown = status("VmPeak").saturating_sub(before);
        eprintln!(
            "{threads} threads: peak {} MiB above the start, {} MiB after they ended; \
             arena_max {:?}",
            grown >> 20,
            status("VmSize").saturating_sub(before) >> 20,
            std::env::var("GLIBC_TUNABLES").ok()
        );
    }
    // Sixteen threads at most: an arena's heap, a stack and a block's
    // pixels each, the calling thread's arena among them already.
    let bound = 16 * (ARENA_HEAP + THREAD_STACK + u64::from(BLOCK * BLOCK * 4));
    assert!(
        grown <= bound,
        "{} MiB is beyond an arena, a stack and a block a thread ({} MiB)",
        grown >> 20,
        bound >> 20
    );
}

/// Measurement of a tile's time and bytes: a tile of [`BLOCK`] pixels from
/// the middle of a busy page at 96, 192 and 600 dots an inch -- the
/// median of [`RUNS`] draws, the store warm after the first -- and the
/// least budget of bytes the tile draws within from a cold store, found
/// by halving.
#[test]
#[ignore = "a measurement: run it with --ignored when measurement 0362 is taken again, alone, in a release build"]
#[expect(
    clippy::cast_possible_truncation,
    reason = "the page's centre in pixels at 600 dpi, far within i32"
)]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn a_tile_s_time_and_least_bytes_at_three_resolutions() {
    let page = page();
    for dpi in [96.0, 192.0, 600.0] {
        let centre = (PAGE.0 / 2.0 * dpi / 72.0, PAGE.1 / 2.0 * dpi / 72.0);
        let request = tile(dpi, centre.0 as i32 - 128, centre.1 as i32 - 128);
        let warm = rasteriser(1 << 32);
        let times: Vec<i64> = (0..RUNS)
            .map(|_| {
                let start = Instant::now();
                let drawn = warm.draw(&page, &request);
                let took = start.elapsed();
                assert!(drawn.is_ok(), "the tile draws");
                i64::try_from(took.as_nanos()).expect("nanoseconds within i64")
            })
            .collect();
        let times = Sample::of_integers(&times).expect("draws");
        let time = |nanoseconds: i64| {
            Duration::from_nanos(u64::try_from(nanoseconds).expect("a time no less than nought"))
        };
        let cold = {
            let start = Instant::now();
            let drawn = rasteriser(1 << 32).draw(&page, &request);
            assert!(drawn.is_ok(), "the tile draws");
            start.elapsed()
        };
        let (mut refused, mut drew) = (0_u64, 1_u64 << 32);
        while drew - refused > 1024 {
            let middle = refused + (drew - refused) / 2;
            if rasteriser(middle).draw(&page, &request).is_ok() {
                drew = middle;
            } else {
                refused = middle;
            }
        }
        eprintln!(
            "{dpi} dpi: median {:?} warm (fastest {:?}, slowest {:?}), {cold:?} cold; \
             least budget {} KiB",
            time(times.median_rounded()),
            time(times.least_rounded()),
            time(times.most_rounded()),
            drew >> 10
        );
        assert!(
            drew >= u64::from(BLOCK * BLOCK * 4),
            "a tile reserves its block's pixels at least"
        );
    }
}
