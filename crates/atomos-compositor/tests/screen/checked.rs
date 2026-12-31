// SPDX-License-Identifier: GPL-3.0-or-later

//! The check of every frame against it drawn whole, on a screen that
//! draws through the compositor's own frames into a framebuffer of its
//! own ([`Stored`]): switched on, the next frame is drawn whole; a frame
//! drawn on a buffer older than its age says is caught.

use std::rc::Rc;

use atomos_compositor::compose::{Check, Composer, Target};
use atomos_compositor::desktop::Desktop;
use atomos_compositor::paint::View;
use atomos_compositor::session::{Error, Head, Rendered, Screen, Session};
use atomos_compositor::time::now_us;
use atomos_display_scale::Scale;
use atomos_graphics::{
    Colour, Display, Error as GraphicsError, Frame, Offscreen, Rect, Renderer, Size,
};
use atomos_journal::Priority;
use atomos_journal::message::compositor::{COMPOSITOR_DAMAGE_CHECK, COMPOSITOR_DAMAGE_DIFFERS};
use atomos_monotonic::{Monotonic, Now};
use atomos_testkit::timeout::Timeout;

use super::common::keyboard::us;
use super::common::named;
use super::common::world::World;

/// A screen drawn through the compositor's own frames into a framebuffer
/// of its own. One that `forgets` claims
/// to keep the last frame and never does: each frame begins on a
/// new framebuffer cleared black, while its age says 1 -- what a driver that
/// misreports `EGL_EXT_buffer_age` would do, and what the check is there
/// to catch.
#[derive(Debug)]
struct Stored {
    renderer: Renderer,
    target: Storing,
    composer: Composer,
}

#[derive(Debug)]
struct Storing {
    framebuffer: Offscreen,
    size: Size,
    forgets: bool,
    drawn: bool,
}

impl Target for Storing {
    fn age(&mut self, _renderer: &mut Renderer) -> Result<u32, GraphicsError> {
        Ok(u32::from(self.drawn || self.forgets))
    }

    fn begin<'r>(&mut self, renderer: &'r mut Renderer) -> Result<Frame<'r>, GraphicsError> {
        if self.forgets {
            // A new framebuffer's pixels are undefined; GL may hand back
            // the memory of the one before, the frame it is to forget.
            self.framebuffer = renderer.offscreen(self.size)?;
            let mut frame = renderer.frame(&mut self.framebuffer)?;
            frame.clear(Colour::BLACK, &[Rect::of(self.size)]);
            frame.finish()?;
        }
        self.drawn = true;
        renderer.frame(&mut self.framebuffer)
    }
}

impl Stored {
    fn new(forgets: bool, size: Size) -> Self {
        let mut renderer =
            Renderer::new(&Display::surfaceless().expect("a display")).expect("a renderer");
        let framebuffer = renderer.offscreen(size).expect("a framebuffer");
        Self {
            renderer,
            target: Storing {
                framebuffer,
                size,
                forgets,
                drawn: false,
            },
            composer: Composer::new(size),
        }
    }

    /// What the framebuffer holds, RGBA rows from the top.
    fn held(&mut self) -> Vec<u8> {
        self.renderer
            .read(&self.target.framebuffer, Rect::of(self.target.size))
            .expect("the framebuffer read")
    }

    /// The pixels the last frame drawn repainted.
    const fn damaged(&self) -> u64 {
        self.composer.painted().damaged
    }
}

impl Screen for Stored {
    /// `CLOCK_MONOTONIC`, as a monitor's.
    fn clock(&self) -> Rc<dyn Now> {
        Rc::new(Monotonic)
    }

    fn blank(&mut self) -> Result<(), Error> {
        unreachable!("a stored screen serves no kiosk, which alone blanks")
    }

    fn unblank(&mut self) {
        unreachable!("a stored screen serves no kiosk, which alone blanks")
    }

    fn heads(&self) -> Vec<Head> {
        vec![Head {
            name: String::from("STORED-1"),
            description: String::from("a stored framebuffer"),
            make: String::from("atomos"),
            model: String::from("STORED-1"),
            size_millimetres: (0, 0),
            size: self.target.size,
            refresh_millihertz: 60_000,
            vblank_duration_us: 0,
            scale: Scale::ONE,
            serial: 1,
            crtc: 0,
            device: None,
        }]
    }

    fn renderer(&mut self) -> &mut Renderer {
        &mut self.renderer
    }

    fn render(
        &mut self,
        _head: usize,
        desktop: &mut Desktop,
        view: &View,
        _interval_us: i64,
        _presentation_us: Option<i64>,
    ) -> Result<Rendered, Error> {
        if !self
            .composer
            .compose(&mut self.renderer, &mut self.target, desktop, view)?
        {
            return Ok(Rendered::Unchanged);
        }
        self.renderer.finish()?;
        Ok(Rendered::Shown(now_us()?))
    }

    fn set_checking(&mut self, on: bool) {
        self.composer.set_checking(on);
    }

    fn check(&self, _head: usize) -> Check {
        self.composer.check()
    }
}

#[test]
fn switched_on_the_check_draws_the_next_frame_whole() {
    // The buffers hold frames drawn not layer by layer, which a checked
    // frame drawn by its damage would keep, and the check would hold to
    // the bit against its own (measurement 0155).
    let size = Size {
        width: 64,
        height: 48,
    };
    let session = Session::new(Stored::new(false, size), us(), None).expect("a session");
    let mut world = World::serving(session);
    let window = world.shown(30, 20, 0xffff_0000);
    let changed = |world: &mut World<Stored>, pixel: u32| {
        let frames = world.session.statistics().drawn();
        let buffer = world.buffer(30, 20, pixel);
        window.surface.attach(Some(&buffer), 0, 0);
        window.surface.damage_buffer(0, 0, 1, 1);
        window.surface.commit();
        let started = std::time::Instant::now();
        while world.session.statistics().drawn() == frames {
            world.pump();
            assert!(
                started.elapsed() < Timeout::Answer.duration(),
                "the changed frame never drawn"
            );
        }
        world.session.screen().damaged()
    };
    // Unchecked, a pixel changed repaints that pixel.
    assert_eq!(changed(&mut world, 0xff00_ff00), 1);
    world.session.set_checking(true);
    assert_eq!(changed(&mut world, 0xff00_00ff), 64 * 48);
    assert_eq!(world.session.screen().check(0), Check::Same);
    // Checked from then on, a pixel changed repaints that pixel again.
    assert_eq!(changed(&mut world, 0xffff_ffff), 1);
    assert_eq!(world.session.screen().check(0), Check::Same);
}

#[test]
fn a_frame_drawn_on_a_buffer_older_than_it_says_is_caught_by_the_check() {
    let mut session = Session::new(
        Stored::new(
            true,
            Size {
                width: 64,
                height: 48,
            },
        ),
        us(),
        None,
    )
    .expect("a session");
    session.set_checking(true);
    assert!(session.is_checking());
    let mut world = World::serving(session);
    let window = world.shown(30, 20, 0xffff_0000);
    // The first frame is drawn whole, and is what it should be; the
    // window's is drawn where it appeared, on a buffer that kept nothing,
    // and differs; the session asks for the next, drawn whole: the same.
    let started = std::time::Instant::now();
    while world.session.screen().check(0) != Check::Same || world.session.statistics().checked() < 3
    {
        world.pump();
        assert!(
            started.elapsed() < Timeout::Answer.duration(),
            "never the same again"
        );
    }
    let differing = world.session.statistics().differing();
    assert!(differing >= 1, "{}", world.session.statistics().said());
    let _ = world.session.take_said();
    // A pixel changed: drawn alone on a buffer that kept nothing, the
    // frame is black but for it, and the check says where.
    let buffer = world.buffer(30, 20, 0xff00_ff00);
    window.surface.attach(Some(&buffer), 0, 0);
    window.surface.damage_buffer(0, 0, 1, 1);
    let _frame = window.surface.frame(&world.handle(), ());
    window.surface.commit();
    // Until it is checked: a frame callback asked for before may be told
    // done by a frame drawn before the change.
    let started = std::time::Instant::now();
    while world.session.statistics().differing() == differing {
        world.pump();
        assert!(
            started.elapsed() < Timeout::Answer.duration(),
            "the changed frame never checked"
        );
    }
    let said = named(world.session.take_said());
    let differs = said
        .iter()
        .find(|(priority, message, _)| {
            *priority == Priority::Error && *message == COMPOSITOR_DAMAGE_DIFFERS.name
        })
        .unwrap_or_else(|| panic!("no difference said: {said:?}"));
    assert!(
        differs.2.ends_with(": the next is drawn whole"),
        "{differs:?}"
    );
    // Said by its count: the next frame, which the session asks for at
    // once, may have been checked already.
    let pixels: u64 = differs
        .2
        .trim_start_matches("a frame drawn by its damage differs from it drawn whole in ")
        .split(' ')
        .next()
        .and_then(|count| count.parse().ok())
        .unwrap_or_else(|| panic!("no count: {differs:?}"));
    assert!(pixels > 1000, "{differs:?}");
    // What is shown is the frame drawn whole, over the one drawn by its
    // damage in the same buffer: the background and the window, nowhere
    // the black the buffer began with.
    let held = world.session.screen().held();
    assert_eq!(held.len(), 64 * 48 * 4);
    assert!(
        held.chunks(4).all(|pixel| pixel[..3] != [0, 0, 0]),
        "black shown"
    );
    assert!(held.chunks(4).any(|pixel| pixel[..3] == [36, 31, 49]));
    assert!(held.chunks(4).any(|pixel| pixel[..3] == [0, 255, 0]));
    assert_eq!(world.session.statistics().differing(), differing + 1);
    // The next frame, asked for by the session with nothing else changed,
    // is drawn whole: the same.
    let started = std::time::Instant::now();
    while world.session.screen().check(0) != Check::Same {
        world.pump();
        assert!(
            started.elapsed() < Timeout::Answer.duration(),
            "never drawn again"
        );
    }
    assert_eq!(world.session.statistics().differing(), differing + 1);
    // Switched off, nothing more is checked.
    world.session.set_checking(false);
    assert!(!world.session.is_checking());
    assert_eq!(
        named(world.session.take_said()),
        [(
            Priority::Notice,
            COMPOSITOR_DAMAGE_CHECK.name,
            "the check of every frame against it drawn whole is off".to_owned()
        )]
    );
}
