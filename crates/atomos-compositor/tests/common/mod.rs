// SPDX-License-Identifier: GPL-3.0-or-later

//! What the compositor's integration tests share, a topic a file of its own
//! (§5d rule 30).

#![expect(
    dead_code,
    reason = "every test binary compiles all of this and none uses all of it"
)]

pub(crate) mod clock;
pub(crate) mod desktop;
pub(crate) mod devices;
pub(crate) mod input_method;
pub(crate) mod keyboard;
pub(crate) mod logind;
pub(crate) mod manager;
pub(crate) mod readable;
pub(crate) mod screen;
pub(crate) mod session_loop;
pub(crate) mod shell;
pub(crate) mod transfer;
pub(crate) mod world;
