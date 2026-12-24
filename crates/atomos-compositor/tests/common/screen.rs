// SPDX-License-Identifier: GPL-3.0-or-later

//! The screen a test's own [`Screen`](atomos_compositor::session::Screen)
//! stands on: a small headless one, which draws as the session's does.

use atomos_compositor::headless::Headless;
use atomos_compositor::time::{Clock, Monotonic};
use atomos_wayland::output::Scale;

/// A headless screen of 64x48 pixels at 60 Hz on `CLOCK_MONOTONIC`, which
/// a test's screen wraps and draws through.
pub(crate) fn headless() -> Headless {
    headless_on(Monotonic)
}

/// A headless screen as [`headless`] makes it, on `clock`, its vertical
/// blanks falling on the clock's time now.
pub(crate) fn headless_on(clock: impl Clock + 'static) -> Headless {
    Headless::new(
        atomos_graphics::Size {
            width: 64,
            height: 48,
        },
        Scale::ONE,
        60_000,
        clock,
    )
    .expect("a headless screen")
}
