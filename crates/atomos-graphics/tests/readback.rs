// SPDX-License-Identifier: Apache-2.0

//! Pixels read back without the renderer's thread waiting for the GPU
//! (roadmap M22.81): what a read back gives is what a frame drew -- the
//! synchronous read is the oracle -- each read back holds the frame it was
//! started on, and the end of the GPU's work is told by a descriptor.

mod common;

use std::time::Duration;

use atomos_graphics::{
    Colour, Error, Finished, Offscreen, Readbacks, Rect, Renderer, Size, Ticket,
};
use atomos_statistics::{Level, Sample};
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::time::Timespec;
use atomos_testkit::timeout::Timeout;

use common::{pixel, renderer};

const RED: Colour = Colour {
    red: 1.0,
    green: 0.0,
    blue: 0.0,
    alpha: 1.0,
};

const GREEN: Colour = Colour {
    red: 0.0,
    green: 1.0,
    blue: 0.0,
    alpha: 1.0,
};

const WHITE: Colour = Colour {
    red: 1.0,
    green: 1.0,
    blue: 1.0,
    alpha: 1.0,
};

/// An offscreen of `size` drawn `colour` whole, with a white pixel at its
/// corner (`size` less one each way): a frame whose rows a read back
/// cannot turn over unnoticed.
fn drawn_offscreen(renderer: &mut Renderer, size: Size, colour: Colour) -> Offscreen {
    let mut target = renderer.offscreen(size).expect("an offscreen");
    let mut frame = renderer.frame(&mut target).expect("a frame");
    let whole = [Rect::of(size)];
    frame.clear(colour, &whole);
    let corner = Rect {
        x: i32::try_from(size.width - 1).expect("a width"),
        y: i32::try_from(size.height - 1).expect("a height"),
        width: 1,
        height: 1,
    };
    frame.fill(corner, WHITE, &whole);
    frame.finish().expect("the frame");
    target
}

/// Whether `readbacks`' descriptor says a wait ended within `within`: the
/// loop's own wait, which the renderer's thread never makes on the GPU.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn told(readbacks: &Readbacks, within: Duration) -> bool {
    let timeout = Timespec {
        tv_sec: i64::try_from(within.as_secs()).expect("seconds"),
        tv_nsec: 0,
    };
    let mut asked = [PollFd::new(readbacks, PollFlags::IN)];
    poll(&mut asked, Some(&timeout)).expect("polled") == 1
}

/// The `count` read backs `readbacks` was given, finished: taken on each
/// time their descriptor says so, each step waited for as long as a
/// thread's answer is.
fn all_finished(renderer: &Renderer, readbacks: &mut Readbacks, count: usize) -> Vec<Finished> {
    let mut finished = Vec::new();
    while finished.len() < count {
        assert!(
            told(readbacks, Timeout::Answer.duration()),
            "a read back not told in time"
        );
        finished.extend(
            readbacks
                .finished(renderer)
                .expect("the read backs' own renderer"),
        );
    }
    finished
}

#[test]
fn a_read_back_gives_what_the_synchronous_read_gives() {
    let mut renderer = renderer();
    let size = Size {
        width: 37,
        height: 23,
    };
    let part = Rect {
        x: 30,
        y: 20,
        width: 7,
        height: 3,
    };
    // The oracle: the synchronous read of each frame, before its read back
    // takes it.
    let whole_target = drawn_offscreen(&mut renderer, size, RED);
    let read = renderer
        .read(&whole_target, Rect::of(size))
        .expect("the pixels");
    let part_target = drawn_offscreen(&mut renderer, size, RED);
    let read_part = renderer
        .read(&part_target, part)
        .expect("the pixels in part");
    let mut readbacks = Readbacks::new(&renderer).expect("read backs");
    let whole = readbacks
        .start(&mut renderer, whole_target, Rect::of(size))
        .expect("started whole");
    let corner = readbacks
        .start(&mut renderer, part_target, part)
        .expect("started in part");
    let finished = all_finished(&renderer, &mut readbacks, 2);
    let [(first, Ok(first_pixels)), (second, Ok(second_pixels))] = finished.as_slice() else {
        panic!("two read backs finished: {finished:?}");
    };
    assert_eq!((*first, *second), (whole, corner));
    assert_eq!(first_pixels, &read);
    assert_eq!(second_pixels, &read_part);
    assert_eq!(pixel(first_pixels, 37, 0, 0), [255, 0, 0, 255]);
    assert_eq!(pixel(first_pixels, 37, 36, 22), [255, 255, 255, 255]);
    assert_eq!(pixel(second_pixels, 7, 6, 2), [255, 255, 255, 255]);
    assert_eq!(second_pixels.len(), 7 * 3 * 4);
    // Nothing more is told once all is taken.
    assert!(!told(&readbacks, Duration::ZERO));
    assert!(
        readbacks
            .finished(&renderer)
            .expect("the read backs' own renderer")
            .is_empty()
    );
}

#[test]
fn each_read_back_holds_the_frame_drawn_into_the_target_it_took() {
    // A read back takes its framebuffer: frames drawn after it starts,
    // before anything is finished, go into other targets and are not in
    // it -- a screen cast's frames each the frame they name.
    let mut renderer = renderer();
    let size = Size {
        width: 16,
        height: 9,
    };
    let mut readbacks = Readbacks::new(&renderer).expect("read backs");
    let mut started = Vec::new();
    for colour in [RED, GREEN, RED, GREEN, RED] {
        let target = drawn_offscreen(&mut renderer, size, colour);
        started.push(
            readbacks
                .start(&mut renderer, target, Rect::of(size))
                .expect("started"),
        );
    }
    let mut finished = all_finished(&renderer, &mut readbacks, started.len());
    finished.sort_by_key(|(ticket, _)| *ticket);
    let tickets: Vec<Ticket> = finished.iter().map(|(ticket, _)| *ticket).collect();
    assert_eq!(tickets, started);
    let colours: Vec<[u8; 4]> = finished
        .iter()
        .map(|(_, pixels)| pixel(pixels.as_ref().expect("the pixels"), 16, 3, 3))
        .collect();
    assert_eq!(
        colours,
        [
            [255, 0, 0, 255],
            [0, 255, 0, 255],
            [255, 0, 0, 255],
            [0, 255, 0, 255],
            [255, 0, 0, 255]
        ]
    );
}

#[test]
fn a_read_back_off_its_target_or_of_another_renderer_is_refused() {
    let mut renderer = renderer();
    let size = Size {
        width: 8,
        height: 8,
    };
    let mut readbacks = Readbacks::new(&renderer).expect("read backs");
    for outside in [
        Rect {
            x: 1,
            y: 0,
            width: 8,
            height: 8,
        },
        Rect {
            x: 0,
            y: 0,
            width: 0,
            height: 1,
        },
        Rect {
            x: -1,
            y: 0,
            width: 1,
            height: 1,
        },
    ] {
        let target = renderer.offscreen(size).expect("an offscreen");
        assert!(
            matches!(
                readbacks.start(&mut renderer, target, outside),
                Err(Error::Outside { rect, size: refused }) if rect == outside && refused == size
            ),
            "{outside:?}"
        );
    }
    // Another renderer's target, and read backs of another renderer.
    let mut other = common::renderer();
    let others = other.offscreen(size).expect("another's offscreen");
    assert!(matches!(
        readbacks.start(&mut renderer, others, Rect::of(size)),
        Err(Error::Foreign { .. })
    ));
    let others = other.offscreen(size).expect("another's offscreen");
    assert!(matches!(
        readbacks.start(&mut other, others, Rect::of(size)),
        Err(Error::Foreign { .. })
    ));
    assert!(matches!(
        readbacks.finished(&other),
        Err(Error::Foreign { .. })
    ));
    // Nothing was started: nothing is ever told.
    assert!(!told(&readbacks, Duration::ZERO));
}

#[test]
fn read_backs_dropped_on_their_way_leave_the_renderer_whole() {
    // The waiting thread is joined, the fences destroyed there and the
    // targets and buffers in their context, at either stage: the renderer
    // draws and reads on.
    let mut renderer = renderer();
    let size = Size {
        width: 64,
        height: 64,
    };
    for copies in [false, true] {
        let mut readbacks = Readbacks::new(&renderer).expect("read backs");
        for colour in [RED, GREEN] {
            let target = drawn_offscreen(&mut renderer, size, colour);
            readbacks
                .start(&mut renderer, target, Rect::of(size))
                .expect("started");
        }
        if copies {
            // A drawing's fence waited out and its copy sent: dropped with
            // a copy on its way.
            assert!(told(&readbacks, Timeout::Answer.duration()), "told drawn");
            assert!(readbacks.finished(&renderer).expect("taken on").is_empty());
        }
        drop(readbacks);
    }
    let target = drawn_offscreen(&mut renderer, size, GREEN);
    let read = renderer.read(&target, Rect::of(size)).expect("the pixels");
    assert_eq!(pixel(&read, 64, 1, 1), [0, 255, 0, 255]);
}

#[test]
fn the_renderer_says_its_version_and_reads_back_from_es_3() {
    let renderer = renderer();
    // Mesa's every driver of the build machines and the laptop: a context
    // asked for 2.0 is the newest that keeps 2.0's interface.
    assert!(
        renderer.version().starts_with("OpenGL ES 3."),
        "{}",
        renderer.version()
    );
    assert!(Readbacks::new(&renderer).is_ok());
}

/// The distribution of `samples` of `what`, measured on `renderer`, as a
/// line of the measurement's: each percentile by the one definition of a
/// quantile ([`Sample::quantile`], Hyndman and Fan's eighth), to the
/// microsecond.
fn said(what: &str, samples: &[Duration], renderer: &str) -> String {
    let microseconds: Vec<f64> = samples
        .iter()
        .map(|sample| sample.as_secs_f64() * 1e6)
        .collect();
    let sample = Sample::new(&microseconds).expect("a sample or more");
    format!(
        "MEASURED {what}, microseconds: min {:.0}, p5 {:.0}, p25 {:.0}, median {:.0}, p75 {:.0}, p95 {:.0}, p99 {:.0}, max {:.0} ({} samples; {renderer})",
        sample.least(),
        sample.quantile(Level::percent::<5>()),
        sample.quantile(Level::percent::<25>()),
        sample.median(),
        sample.quantile(Level::percent::<75>()),
        sample.quantile(Level::percent::<95>()),
        sample.quantile(Level::percent::<99>()),
        sample.most(),
        sample.count(),
    )
}

#[test]
#[ignore = "a measurement: run it with --ignored when the machine to measure runs nothing else"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn how_long_the_renderer_s_thread_is_held_by_a_read_back() {
    // A 1920x1080 frame of forty textured quads blended over it, the work
    // a GPU -- or the software rasteriser -- is still doing when the read
    // is asked; 300 samples of each way (a latency claim needs 300).
    let mut renderer = renderer();
    let size = Size {
        width: 1920,
        height: 1080,
    };
    let texels = vec![0x80_u8; 256 * 256 * 4];
    let texture = renderer
        .upload(
            atomos_graphics::Format::Argb8888,
            Size {
                width: 256,
                height: 256,
            },
            256 * 4,
            &texels,
        )
        .expect("a texture");
    let mut readbacks = Readbacks::new(&renderer).expect("read backs");
    let draw = |renderer: &mut Renderer| {
        let mut target = renderer.offscreen(size).expect("an offscreen");
        let whole = [Rect::of(size)];
        let mut frame = renderer.frame(&mut target).expect("a frame");
        frame.clear(RED, &whole);
        for _ in 0..40 {
            frame.draw(
                &texture,
                Rect::of(texture.size()),
                Rect::of(size),
                0.5,
                &whole,
            );
        }
        frame.finish().expect("the frame");
        target
    };
    let (mut waited, mut sent, mut copying, mut until_told, mut mapped) =
        (vec![], vec![], vec![], vec![], vec![]);
    let (mut idle, mut beside) = (vec![], vec![]);
    // Three tiny framebuffers, each made with the context made current
    // (`eglMakeCurrent`): what the renderer's every call does first, and
    // what would wait if the read backs' thread held EGL's display lock
    // through its wait.
    let small = Size {
        width: 1,
        height: 1,
    };
    let three_made = |renderer: &mut Renderer| {
        let start = std::time::Instant::now();
        for _ in 0..3 {
            let _made = renderer.offscreen(small).expect("a framebuffer");
        }
        start.elapsed()
    };
    for _ in 0..300 {
        let target = draw(&mut renderer);
        let start = std::time::Instant::now();
        let _pixels = renderer.read(&target, Rect::of(size)).expect("the pixels");
        waited.push(start.elapsed());
        idle.push(three_made(&mut renderer));
        let target = draw(&mut renderer);
        let start = std::time::Instant::now();
        readbacks
            .start(&mut renderer, target, Rect::of(size))
            .expect("started");
        sent.push(start.elapsed());
        beside.push(three_made(&mut renderer));
        // The drawing done: the copy sent, the thread held that long.
        assert!(told(&readbacks, Timeout::Answer.duration()), "told drawn");
        let copy = std::time::Instant::now();
        assert!(readbacks.finished(&renderer).expect("copied").is_empty());
        copying.push(copy.elapsed());
        // The copy done: mapped and copied out.
        assert!(told(&readbacks, Timeout::Answer.duration()), "told copied");
        until_told.push(start.elapsed());
        let map = std::time::Instant::now();
        let finished = readbacks.finished(&renderer).expect("finished");
        mapped.push(map.elapsed());
        assert!(matches!(finished.as_slice(), [(_, Ok(_))]));
    }
    for (what, samples) in [
        ("glReadPixels into memory, the thread held", &waited),
        ("a read back started, the thread held", &sent),
        ("its copy sent once drawn, the thread held", &copying),
        (
            "a read back started until its copy was told done",
            &until_told,
        ),
        ("a read back mapped and copied, the thread held", &mapped),
        (
            "three 1x1 framebuffers made, no read back on its way",
            &idle,
        ),
        (
            "three 1x1 framebuffers made while a read back's drawing is waited for",
            &beside,
        ),
    ] {
        eprintln!("{}", said(what, samples, renderer.name()));
    }
}
