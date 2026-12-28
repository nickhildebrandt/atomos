// SPDX-License-Identifier: GPL-3.0-or-later

//! What the daemon's tests share: an activation token as the compositor
//! writes one, and a message as the bus carries it.

#![allow(
    dead_code,
    reason = "every test binary compiles all of this, and only some use all of it"
)]

use std::num::NonZeroU32;

use atomos_dbus::message::Message;

/// An activation token as the compositor writes one: 128 bits in 32
/// lowercase hexadecimal digits (`atomos_wayland::activation::Token`).
pub(crate) const TOKEN: &str = "4a0c6e1f9b2d8a7c5e3f1b0d9c8a7e6f";

/// `message` as the bus carries it to its destination: encoded and read
/// back.
pub(crate) fn carried(message: &Message) -> Message {
    Message::read(&message.encode(NonZeroU32::MIN).expect("encoded")).expect("read back")
}
