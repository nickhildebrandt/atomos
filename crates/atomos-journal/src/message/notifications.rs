// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-notifications, the session's notification
//! daemon, which shows what the person's apps ask it to and keeps the
//! person's record of them.

use super::Message;
use super::declaration::messages;

messages! {
    /// A notification was refused: its caller could not be told.
    NOTIFICATION_REFUSED = Message {
        id: 0x5931_aa49_34eb_442b_8f4a_6a3b_9045_b980,
        name: "notification-refused",
        subject: "A notification was refused for its caller",
        explanation: "A program asked the notification daemon to show a \
                      notification, and the daemon could not tell who asked: \
                      the caller was no process of the person's, or it was \
                      gone before the daemon placed it by its process \
                      descriptor, or the bus did not answer who it was within \
                      the bound. The daemon shows nothing it cannot place, \
                      and refused the call; the entry says why.",
        remedy: "Nothing, where the caller had ended. Where a program of the \
                 person's is refused again and again, the entry's cause names \
                 what failed: a bus that does not answer, or a process the \
                 daemon cannot read under /proc.",
        finding: None,
    };
}
