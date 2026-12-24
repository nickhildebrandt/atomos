// SPDX-License-Identifier: GPL-3.0-or-later

//! What the server's tests share (§5d rule 30): the server answering a
//! message as it does when the shell's connection owns the shell's name.

use atomos_dbus::message::Message;
use atomos_notifications::caller::Caller;
use atomos_notifications::service::{self, Answer};
use atomos_notifications::store::Store;

/// The connection that owns the shell's name in these tests.
pub(crate) const SHELL_OWNER: &str = ":1.9";

/// `message` answered by the server holding `store`, its sender a process
/// of the person's outside every app's unit, as the tests' callers are
/// unless one says otherwise.
pub(crate) fn answered(store: &mut Store, message: &Message) -> Answer {
    service::answer(
        store,
        message,
        Some(SHELL_OWNER),
        || Some(Caller::Host),
        1_000,
        "0.1.0 (test)",
    )
}
