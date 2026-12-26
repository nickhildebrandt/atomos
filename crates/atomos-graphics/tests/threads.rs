// SPDX-License-Identifier: Apache-2.0

//! Renderers on many threads at once, each on its own surfaceless display --
//! which EGL makes one display for the whole process -- made, drawn with and
//! dropped again and again, as parallel tests and a compositor's outputs
//! do. A renderer that goes must never hold up another thread's EGL call:
//! its context is kept, not destroyed (GR-14), since radeonsi's destruction
//! of one, racing another thread's shader compile, waited forever under the
//! display's lock. Every thread is waited for within a bound, and one that
//! does not come back fails the test rather than hanging it.

use std::sync::mpsc;
use std::thread;

use atomos_graphics::{Colour, Display, Format, Rect, Renderer, Size};
use atomos_testkit::timeout::Timeout;

/// The threads at once: more than the machine's cores, as a test run has.
const THREADS: usize = 24;

/// How often each thread makes, draws with and drops a renderer.
const ROUNDS: usize = 12;

/// One renderer's life: a texture and an output made, a frame drawn and read
/// back, everything dropped -- the output last, holding the context, as a
/// headless compositor drops it.
fn one_life() {
    let size = Size {
        width: 16,
        height: 16,
    };
    let mut renderer =
        Renderer::new(&Display::surfaceless().expect("the display")).expect("a renderer");
    let texture = renderer
        .upload(Format::Abgr8888, size, 64, &[255; 1024])
        .expect("a texture");
    let mut output = renderer.offscreen(size).expect("an output");
    let mut frame = renderer.frame(&mut output).expect("a frame");
    frame.clear(Colour::BLACK, &[Rect::of(size)]);
    frame.draw(
        &texture,
        Rect::of(size),
        Rect::of(size),
        1.0,
        &[Rect::of(size)],
    );
    frame.finish().expect("the frame");
    let pixels = renderer.read(&output, Rect::of(size)).expect("the pixels");
    assert_eq!(&pixels[..4], [255, 255, 255, 255]);
    drop(texture);
    drop(renderer);
    drop(output);
}

/// Contexts of the surfaceless display are kept, never destroyed, so no
/// thread's EGL call waits behind another's.
///
/// Verifies: GR-14
#[test]
fn renderers_made_and_dropped_on_many_threads_at_once_never_wait_on_each_other_gr_14() {
    let (done, finished) = mpsc::channel();
    for _ in 0..THREADS {
        let done = done.clone();
        thread::spawn(move || {
            for _ in 0..ROUNDS {
                one_life();
            }
            done.send(()).expect("the test is waiting");
        });
    }
    for thread in 0..THREADS {
        assert!(
            atomos_testkit::waited::received(&finished, Timeout::Answer).is_ok(),
            "{thread} of {THREADS} threads came back; the rest hang in EGL"
        );
    }
}
