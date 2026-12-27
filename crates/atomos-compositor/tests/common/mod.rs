// SPDX-License-Identifier: GPL-3.0-or-later

//! What the compositor's integration tests share, a topic a file of its own
//! (§5d rule 30).

#![expect(
    dead_code,
    reason = "every test binary compiles all of this and none uses all of it"
)]

pub(crate) mod captures;
pub(crate) mod child;
pub(crate) mod clock;
pub(crate) mod desktop;
pub(crate) mod devices;
pub(crate) mod gestures;
pub(crate) mod globals;
pub(crate) mod input_method;
pub(crate) mod keyboard;
pub(crate) mod lock;
pub(crate) mod logind;
pub(crate) mod manager;
pub(crate) mod motion;
pub(crate) mod program;
pub(crate) mod record;
pub(crate) mod returns;
pub(crate) mod screen;
pub(crate) mod shell;
pub(crate) mod transfer;
pub(crate) mod world;

use atomos_wayland_protocols::WireString;

/// `text` as a message sends it: a test's text, which holds no NUL.
pub(crate) fn wire(text: &str) -> WireString {
    WireString::new(text).expect("no NUL")
}
