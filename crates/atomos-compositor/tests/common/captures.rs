// SPDX-License-Identifier: GPL-3.0-or-later

//! A capture of a session's screen, as a taker without a loop takes it.

use std::sync::{Arc, mpsc};

use atomos_compositor::capture::{Asked, Delivery, Elements, Mailbox, Picture, Taken, Wake};
use atomos_compositor::desktop::cast::{Cast, CastId};
use atomos_compositor::paint::View;
use atomos_compositor::scene::Content;
use atomos_compositor::session::Screen;
use atomos_display_scale::Scale;
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::time::Timespec;
use atomos_testkit::timeout::Timeout;
use atomos_wayland::geometry::Point;

use super::world::{HEIGHT, WIDTH, World, near, pixel};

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
pub(crate) fn drawn_by(elements: &Elements<'_>) -> Vec<String> {
    elements
        .as_slice()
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

/// The next picture `world`'s session puts in `mailbox` for its cast
/// `cast`, each read back taken on as the loop takes it on and the clock
/// moved on to each deadline, at most as long as a thread's answer is
/// waited for.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
pub(crate) fn next_picture<S: Screen>(
    world: &mut World<S>,
    mailbox: &Mailbox,
    cast: CastId,
) -> Picture {
    let start = std::time::Instant::now();
    let drawn = world.session.cast_pictures(cast);
    loop {
        world.pump();
        world.session.read_back();
        if let Some(picture) = mailbox.take() {
            return picture;
        }
        let left = Timeout::Answer.duration().saturating_sub(start.elapsed());
        assert!(
            !left.is_zero(),
            "no picture read back, {:?} drawn; the session said {:?}",
            world.session.cast_pictures(cast),
            world.session.take_said()
        );
        if world.session.cast_pictures(cast) == drawn {
            // None drawn yet: the session's next deadline reached, the
            // cast's next picture among them.
            world.rest(start + Timeout::Answer.duration());
            continue;
        }
        // Drawn: its read back waited for, as the loop waits for it, on
        // the read backs' descriptor.
        let readbacks = world.session.readbacks();
        let mut asked = [PollFd::new(&readbacks, PollFlags::IN)];
        poll(&mut asked, Some(&Timespec::from(left))).expect("polled");
    }
}

/// Whether every pixel of `picture` is near `pixel`, as read back.
pub(crate) fn all_near(picture: &Picture, pixel: [u8; 4]) -> bool {
    picture
        .pixels
        .as_chunks::<4>()
        .0
        .iter()
        .all(|read| near(*read, pixel))
}

/// Whether no pixel of `picture` is near `pixel`, as read back.
pub(crate) fn none_near(picture: &Picture, pixel: [u8; 4]) -> bool {
    picture
        .pixels
        .as_chunks::<4>()
        .0
        .iter()
        .all(|read| !near(*read, pixel))
}

/// A cast of `cast` started on `world`'s session, streamed -- as a
/// consumer linked to its node streams it --, its pictures put in a
/// mailbox of its own: the cast and the mailbox.
pub(crate) fn cast_started<S: Screen>(world: &mut World<S>, cast: Cast) -> (CastId, Arc<Mailbox>) {
    let mailbox = Arc::new(Mailbox::new(Wake::new().expect("an eventfd")));
    let now = world.now_us();
    let (cast, _) = world
        .session
        .start_cast(cast, false, Some(Arc::clone(&mailbox)), now)
        .expect("a cast");
    world.session.stream_cast(cast, true);
    (cast, mailbox)
}

/// The pictures `world`'s session puts in `mailbox` for its cast `cast`,
/// up to the first whose pixel at `at` is `shown` -- what a cast shows as
/// a change settles, a fade drawn out among them --, at most as long as a
/// thread's answer is waited for.
pub(crate) fn pictures_until<S: Screen>(
    world: &mut World<S>,
    (mailbox, cast): (&Mailbox, CastId),
    at: (u32, u32),
    shown: [u8; 4],
) -> Vec<Picture> {
    let start = std::time::Instant::now();
    let mut pictures = Vec::new();
    loop {
        let picture = next_picture(world, mailbox, cast);
        let reached = pixel_of(&picture, at.0, at.1) == shown;
        pictures.push(picture);
        if reached {
            return pictures;
        }
        assert!(
            start.elapsed() < Timeout::Answer.duration(),
            "no picture showed {shown:?} at {at:?} in time"
        );
    }
}
