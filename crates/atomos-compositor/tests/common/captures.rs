// SPDX-License-Identifier: GPL-3.0-or-later

//! A capture of a session's screen, as a taker without a loop takes it.

use std::sync::mpsc;

use atomos_compositor::capture::{Asked, Delivery, Picture, Taken};
use atomos_compositor::paint::View;
use atomos_compositor::scene::{Content, Element};
use atomos_compositor::session::Screen;
use atomos_display_scale::Scale;
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::time::Timespec;
use atomos_testkit::timeout::Timeout;
use atomos_wayland::geometry::Point;

use super::world::{HEIGHT, WIDTH, World, pixel};

/// The tests' one output, [`WIDTH`] x [`HEIGHT`] at scale one, as a
/// capture of the whole screen draws it.
pub(crate) const SCREEN: View = View {
    origin: Point::new(0, 0),
    scale: Scale::ONE,
    size: atomos_graphics::Size {
        width: WIDTH,
        height: HEIGHT,
    },
};

/// A capture of `asked` started on `world`'s session at its clock's now,
/// its picture let go: nothing where it starts, or why it is refused, said
/// whole.
pub(crate) fn capture_refused<S: Screen>(world: &mut World<S>, asked: Asked) -> Result<(), String> {
    let (to, _pictures) = mpsc::channel();
    let now = world.now_us();
    world
        .session
        .capture(asked, now, Delivery { to, wake: None })
        .map(|_| ())
        .map_err(|refused| atomos_error::said(&refused))
}

/// The pixel at `x`, `y` of `picture`, as RGBA.
pub(crate) fn pixel_of(picture: &Picture, x: u32, y: u32) -> [u8; 4] {
    pixel(&picture.pixels, picture.width, x, y)
}

/// The picture `asked` of `world`'s screen at `at_us`, once the GPU read
/// it back ([`delivered`]).
pub(crate) fn taken_picture<S: Screen>(world: &mut World<S>, asked: Asked, at_us: i64) -> Picture {
    let (to, pictures) = mpsc::channel();
    let ticket = world
        .session
        .capture(asked, at_us, Delivery { to, wake: None })
        .expect("a capture started");
    let (taken, picture) = delivered(world, &pictures);
    assert_eq!(taken, ticket);
    picture.expect("a picture read back")
}

/// What a capture of `world` delivers to `pictures`, once the GPU read it
/// back: the session's read backs' descriptor waited for, as the loop
/// waits for it, each step taken on, at most as long as a thread's answer
/// is waited for.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
pub(crate) fn delivered<S: Screen>(
    world: &mut World<S>,
    pictures: &mpsc::Receiver<Taken>,
) -> Taken {
    let start = std::time::Instant::now();
    loop {
        world.session.read_back();
        if let Ok(taken) = pictures.try_recv() {
            return taken;
        }
        let left = Timeout::Answer.duration().saturating_sub(start.elapsed());
        assert!(!left.is_zero(), "no picture read back");
        // The descriptor is the event: waited for as long as is left.
        let readbacks = world.session.readbacks();
        let mut asked = [PollFd::new(&readbacks, PollFlags::IN)];
        poll(&mut asked, Some(&Timespec::from(left))).expect("polled");
    }
}

/// What a capture's `elements` draw, each by what it shows, where, inside
/// what and how opaque: a texture by its identity and the part of it shown.
pub(crate) fn drawn_by(elements: &[Element<'_>]) -> Vec<String> {
    elements
        .iter()
        .map(|element| {
            let content = match element.content {
                Content::Texture { texture, source } => {
                    format!("texture {:p} {source:?}", std::ptr::from_ref(texture))
                }
                Content::Fill(colour) => format!("fill {colour:?}"),
            };
            format!(
                "{content} at {:?} in {:?} alpha {}",
                element.destination, element.clip, element.alpha
            )
        })
        .collect()
}
