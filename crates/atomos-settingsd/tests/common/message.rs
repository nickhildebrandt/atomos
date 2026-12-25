// SPDX-License-Identifier: GPL-3.0-or-later

//! A call as the bus hands it to the daemon's objects, and what their
//! answers are read for.

use std::num::NonZeroU32;

use atomos_dbus::message::Message;

/// `call` as the bus hands it on: sent, with a serial and a sender.
pub(crate) fn handed(call: Message) -> Message {
    let sent = call.with_sender(":1.7").expect("a sender");
    Message::read(&sent.encode(NonZeroU32::MIN).expect("encoded")).expect("read back")
}

/// `call` -- whose body ends with a string -- as the bus hands it on, its
/// body made unreadable: the string's terminating NUL, the body's last byte,
/// made a letter. Its header reads; its body fails as it is asked for.
pub(crate) fn broken(call: &Message) -> Message {
    let mut bytes = call.encode(NonZeroU32::MIN).expect("encoded");
    let last = bytes.len() - 1;
    bytes[last] = b'x';
    Message::read(&bytes).expect("the header reads; the body is read when asked for")
}

/// The error an answer is, by its name.
pub(crate) fn error_name(answer: &Message) -> Option<String> {
    answer.error_name().map(ToString::to_string)
}
