// SPDX-License-Identifier: GPL-3.0-or-later

//! The screen a test's own [`Screen`](atomos_compositor::session::Screen)
//! stands on: a small headless one, which draws as the session's does.

use atomos_compositor::headless::Headless;
use atomos_compositor::time::now_us;
use atomos_wayland::output::Scale;

/// A headless screen of 64x48 pixels at 60 Hz, which a test's screen wraps
/// and draws through.
pub(crate) fn headless() -> Headless {
    Headless::new(
        atomos_graphics::Size {
            width: 64,
            height: 48,
        },
        Scale::ONE,
        60_000,
        now_us().expect("the clock"),
    )
    .expect("a headless screen")
}
