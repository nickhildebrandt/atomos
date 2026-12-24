// SPDX-License-Identifier: GPL-3.0-or-later

//! A capture of a session's screen, as a taker without a loop takes it.

use std::sync::mpsc;

use atomos_compositor::capture::{Asked, Delivery, Picture};
use atomos_compositor::session::Screen;
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::time::Timespec;
use atomos_testkit::timeout::Timeout;

use super::world::World;

/// The picture `asked` of `world`'s screen at `at_us`, once the GPU read
/// it back: the session's read backs' descriptor waited for, as the loop
/// waits for it, each step taken on, at most as long as a thread's answer
/// is waited for.
pub(crate) fn taken_picture<S: Screen>(world: &mut World<S>, asked: Asked, at_us: i64) -> Picture {
    let (to, pictures) = mpsc::channel();
    let ticket = world
        .session
        .capture(asked, at_us, Delivery { to, wake: None })
        .expect("a capture started");
    let start = std::time::Instant::now();
    loop {
        world.session.read_back();
        if let Ok((taken, picture)) = pictures.try_recv() {
            assert_eq!(taken, ticket);
            return picture.expect("a picture read back");
        }
        let left = Timeout::Answer.duration().saturating_sub(start.elapsed());
        assert!(!left.is_zero(), "no picture read back");
        // The descriptor is the event: waited for as long as is left.
        let readbacks = world.session.readbacks();
        let mut asked = [PollFd::new(&readbacks, PollFlags::IN)];
        poll(&mut asked, Some(&Timespec::from(left))).expect("polled");
    }
}
