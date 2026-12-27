// SPDX-License-Identifier: Apache-2.0

//! A display on a GBM device and a surface on it, presented frame after
//! frame: what the KMS backend does on the card logind hands it, measured
//! here on the machine's render node, where the GPU's driver draws as it
//! does on the card and no session's master is needed. No build machine
//! has one, so it is a measurement run by hand: how long a present (swap
//! and lock) takes, that a surface runs out of buffers while every one is
//! held for scanout, and a cursor buffer's life. That a display with no
//! GBM device makes no cursor buffer runs everywhere.

use std::os::fd::{AsRawFd as _, OwnedFd};
use std::time::Instant;

use atomos_graphics::{
    Colour, CursorBuffer, Display, Error, Format, GbmTarget, Rect, Renderer, ScanoutBuffer, Size,
};

/// The first render node, where the kernel makes it.
const RENDER_NODE: &str = "/dev/dri/renderD128";

/// The GBM display on the render node, which these measurements measure with
/// the GPU's driver behind it: `LIBGL_ALWAYS_SOFTWARE=1` alone would put EGL
/// and GBM on two drivers, which the display refuses, and a run under it
/// fails saying so rather than passing having measured nothing.
fn gbm_display() -> Display {
    let node = OwnedFd::from(
        std::fs::File::options()
            .read(true)
            .write(true)
            .open(RENDER_NODE)
            .expect("the render node"),
    );
    let made = Display::gbm(node);
    assert!(
        !matches!(made, Err(Error::SoftwareForEglOnly)),
        "not measured: LIBGL_ALWAYS_SOFTWARE=1 alone puts EGL and GBM on two \
         drivers, which the GBM display refuses; run it without it on {RENDER_NODE}"
    );
    made.expect("the GBM display")
}

/// That the renderer is the GPU's driver: `GBM_ALWAYS_SOFTWARE=1` puts
/// `kms_swrast` on the node, which draws into dumb buffers that only a card's
/// primary node makes, so what it did here would be no measurement of the
/// driver, and the run fails, naming why, rather than passing having
/// measured nothing.
fn on_the_gpu_s_driver(renderer: &Renderer) {
    assert!(
        !renderer.is_software(),
        "not measured: the renderer is {}, a software rasteriser \
         (GBM_ALWAYS_SOFTWARE=1), whose dumb buffers no render node makes; \
         run it without GBM_ALWAYS_SOFTWARE on {RENDER_NODE}",
        renderer.name()
    );
}

#[test]
#[ignore = "a measurement: run it with --ignored when a render node is at /dev/dri/renderD128"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn frames_on_a_gbm_surface_are_presented_until_every_buffer_is_held() {
    let display = gbm_display();
    let mut renderer = Renderer::new(&display).expect("a renderer");
    let size = Size {
        width: 1920,
        height: 1080,
    };
    on_the_gpu_s_driver(&renderer);
    let mut target = GbmTarget::new(&renderer, size).expect("the GBM surface");
    assert_eq!(target.size(), size);
    let mut held: Vec<ScanoutBuffer> = Vec::new();
    let began = Instant::now();
    let failed = loop {
        let mut frame = match target.frame(&mut renderer) {
            Ok(frame) => frame,
            Err(error) => break error,
        };
        frame.clear(Colour::BLACK, &[Rect::of(size)]);
        frame.fill(
            Rect {
                x: 10,
                y: 10,
                width: 100,
                height: 100,
            },
            Colour {
                red: 1.0,
                green: 0.0,
                blue: 0.0,
                alpha: 1.0,
            },
            &[Rect::of(size)],
        );
        frame.finish().expect("the frame");
        let buffer = target.present().expect("the buffer for scanout");
        assert_eq!((buffer.width(), buffer.height()), (size.width, size.height));
        held.push(buffer);
    };
    eprintln!(
        "{} frames presented in {:?} before the surface had no buffer free",
        held.len(),
        began.elapsed()
    );
    assert!(matches!(failed, Error::NoFreeBuffer), "{failed}");
    assert!(held.len() >= 2, "double buffering at least");
    // A buffer given back after its flip frees the surface again.
    held.remove(0);
    assert!(target.frame(&mut renderer).is_ok());
    // Another renderer, on the same display, draws into none of this one's
    // targets (GR-3).
    let mut other = Renderer::new(&display).expect("another renderer");
    assert!(matches!(
        target.frame(&mut other).map(drop),
        Err(Error::Foreign { what: "GBM target" })
    ));
    // A display that is no GBM display makes no GBM surface.
    let surfaceless = Renderer::new(&Display::surfaceless().expect("the surfaceless display"))
        .expect("a renderer");
    assert!(matches!(
        GbmTarget::new(&surfaceless, size),
        Err(Error::EglExtension { .. })
    ));
}

/// A locked buffer keeps its surfaces alive past its target, and its GEM
/// handle is read the same while it lives.
///
/// Verifies: GR-10, GR-13
#[test]
#[ignore = "a measurement: run it with --ignored when a render node is at /dev/dri/renderD128"]
fn a_scanout_buffer_outlives_its_target_and_goes_back_to_its_surface_gr_10_gr_13() {
    // GR-10: the buffer's release calls back into the EGL surface, which the
    // buffer keeps alive past the target; under Valgrind, no read of freed
    // memory.
    let display = gbm_display();
    let mut renderer = Renderer::new(&display).expect("a renderer");
    let size = Size {
        width: 64,
        height: 32,
    };
    on_the_gpu_s_driver(&renderer);
    let mut target = GbmTarget::new(&renderer, size).expect("the GBM surface");
    let mut frame = target.frame(&mut renderer).expect("a frame");
    frame.clear(Colour::BLACK, &[Rect::of(size)]);
    frame.finish().expect("the frame");
    let buffer = target.present().expect("the buffer for scanout");
    drop(target);
    assert_eq!((buffer.width(), buffer.height()), (64, 32));
    assert!(buffer.stride() >= 64 * 4);
    assert_eq!(buffer.format(), Format::Xrgb8888);
    assert_eq!(buffer.format().fourcc(), u32::from_le_bytes(*b"XR24"));
    // The buffer shared as a dma-buf: a descriptor of its own each time,
    // each a file of the kernel's, both closed when dropped.
    let first = buffer.share().expect("the buffer shared");
    let second = buffer.share().expect("the buffer shared again");
    assert_ne!(first.as_raw_fd(), second.as_raw_fd());
    for shared in [&first, &second] {
        std::fs::File::from(shared.try_clone().expect("a copy of the descriptor"))
            .metadata()
            .expect("the shared buffer is a file");
    }
    drop((first, second));
    // GR-13: GBM's GEM handle of the buffer, the same each time it is
    // asked, while the buffer lives.
    let handle = buffer.handle();
    assert_ne!(handle, 0);
    assert_eq!(buffer.handle(), handle);
    drop(buffer);
    drop(renderer);
}

/// A GBM display is terminated only when nothing made on it is left, in
/// either order a backend drops in.
///
/// Verifies: GR-1
#[test]
#[ignore = "a measurement: run it with --ignored when a render node is at /dev/dri/renderD128"]
fn a_gbm_display_torn_down_leaves_its_thread_free_for_the_next_renderer_gr_1() {
    // GR-1: a GBM display is terminated only when nothing made on it is
    // left, its context released among them; then a renderer on another
    // display, on the same thread, draws and reads back. Both orders a
    // backend drops in: the target first, and the renderer first.
    let size = Size {
        width: 64,
        height: 32,
    };
    for renderer_first in [false, true] {
        let display = gbm_display();
        let mut renderer = Renderer::new(&display).expect("a renderer");
        on_the_gpu_s_driver(&renderer);
        let mut target = GbmTarget::new(&renderer, size).expect("the GBM surface");
        let mut frame = target.frame(&mut renderer).expect("a frame");
        frame.clear(Colour::BLACK, &[Rect::of(size)]);
        frame.finish().expect("the frame");
        let buffer = target.present().expect("the buffer for scanout");
        if renderer_first {
            drop(renderer);
            drop(buffer);
            drop(target);
        } else {
            drop(buffer);
            drop(target);
            drop(renderer);
        }
        drop(display);
        let mut next = Renderer::new(&Display::surfaceless().expect("the surfaceless display"))
            .expect("the next renderer");
        let mut output = next.offscreen(size).expect("an output");
        let mut frame = next.frame(&mut output).expect("its frame");
        frame.clear(Colour::BLACK, &[Rect::of(size)]);
        frame.fill(
            Rect::of(size),
            Colour {
                red: 0.0,
                green: 1.0,
                blue: 0.0,
                alpha: 1.0,
            },
            &[Rect::of(size)],
        );
        frame.finish().expect("its frame");
        let pixels = next.read(&output, Rect::of(size)).expect("its pixels");
        assert!(pixels.chunks(4).all(|pixel| pixel == [0, 255, 0, 255]));
    }
}

#[test]
#[ignore = "a measurement: run it with --ignored when a render node is at /dev/dri/renderD128"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn a_back_buffer_says_how_many_frames_ago_it_was_drawn() {
    // What a compositor drawing only its damage reads before each frame: a
    // buffer never drawn into is of age 0, the whole frame to be drawn; once
    // the swap chain turns, each back buffer holds the frame its age names.
    let display = gbm_display();
    let mut renderer = Renderer::new(&display).expect("a renderer");
    on_the_gpu_s_driver(&renderer);
    let size = Size {
        width: 64,
        height: 32,
    };
    let mut target = GbmTarget::new(&renderer, size).expect("the GBM surface");
    let mut ages = Vec::new();
    let mut shown: Option<ScanoutBuffer> = None;
    for _ in 0..8 {
        ages.push(target.buffer_age(&mut renderer).expect("the age"));
        let mut frame = target.frame(&mut renderer).expect("a frame");
        frame.clear(Colour::BLACK, &[Rect::of(size)]);
        frame.finish().expect("the frame");
        // One buffer on the screen at a time: the one before goes back, as
        // a completed flip gives it back.
        shown = Some(target.present().expect("the buffer for scanout"));
    }
    // Every buffer held for scanout: the question would choose one, and is
    // refused before EGL is asked.
    let mut held: Vec<ScanoutBuffer> = shown.into_iter().collect();
    while let Ok(mut frame) = target.frame(&mut renderer) {
        frame.clear(Colour::BLACK, &[Rect::of(size)]);
        frame.finish().expect("the frame");
        held.push(target.present().expect("the buffer for scanout"));
    }
    assert!(matches!(
        target.buffer_age(&mut renderer),
        Err(Error::NoFreeBuffer)
    ));
    drop(held);
    eprintln!("the back buffers' ages, frame by frame: {ages:?}");
    assert_eq!(ages.first(), Some(&0), "a buffer never drawn into");
    let steady = ages.last().copied().expect("eight ages");
    assert!(
        (2..=4).contains(&steady),
        "a swap chain of two to four buffers: {ages:?}"
    );
    // Another renderer is told nothing of this one's surface (GR-3).
    let mut other = Renderer::new(&display).expect("another renderer");
    assert!(matches!(
        target.buffer_age(&mut other),
        Err(Error::Foreign { what: "GBM target" })
    ));
}

/// A cursor buffer's life, step by step, each row of the table what the
/// step is and what it answers: made transparent, written, written again --
/// mapped a second time, the first mapping unmade --, refused pixels of
/// another size before any mapping, named, written once more
/// after its display and renderer went -- the GBM device it was made on is
/// not gone with them: the buffer keeps it --, and destroyed once, after
/// all of them, the device with it. Mapped twice at once and destroyed
/// while mapped are no rows: the mapping borrows the buffer mutably for one
/// write, so neither can be written (GR-18).
///
/// Verifies: GR-18
#[test]
#[ignore = "a measurement: run it with --ignored when a render node is at /dev/dri/renderD128"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn a_cursor_buffer_s_life_from_its_making_to_its_destruction_gr_18() {
    let display = gbm_display();
    let renderer = Renderer::new(&display).expect("a renderer");
    on_the_gpu_s_driver(&renderer);
    let size = Size {
        width: 64,
        height: 64,
    };
    let picture = |byte: u8| vec![byte; 64 * 64 * 4];
    let mut buffer = CursorBuffer::new(&renderer, size).expect("made, transparent");
    assert_eq!((buffer.size(), buffer.format()), (size, Format::Argb8888));
    assert!(buffer.stride() >= 64 * 4, "a row at least");
    let table: [(&str, Vec<u8>, bool); 3] = [
        ("written", picture(0x80), true),
        ("written again", picture(0xff), true),
        ("pixels of another size", vec![0; 5], false),
    ];
    for (step, pixels, written) in table {
        let answered = buffer.write(&pixels);
        assert_eq!(answered.is_ok(), written, "{step}: {answered:?}");
    }
    let handle = buffer.handle();
    assert_ne!(handle, 0);
    drop(renderer);
    drop(display);
    buffer
        .write(&picture(0x40))
        .expect("written with its display and renderer gone: its device lives with it");
    assert_eq!(buffer.handle(), handle);
    drop(buffer);
}

#[test]
fn a_display_that_is_no_gbm_display_makes_no_cursor_buffer() {
    // Technique: equivalence partitioning of displays, the partition
    // without a GBM device. Oracle: the extension a cursor buffer needs
    // named, and no buffer.
    let surfaceless = Renderer::new(&Display::surfaceless().expect("the surfaceless display"))
        .expect("a renderer");
    let made = CursorBuffer::new(
        &surfaceless,
        Size {
            width: 64,
            height: 64,
        },
    );
    assert!(
        matches!(
            made,
            Err(Error::EglExtension {
                name: "EGL_KHR_platform_gbm"
            })
        ),
        "{made:?}"
    );
}
