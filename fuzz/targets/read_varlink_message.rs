// SPDX-License-Identifier: Apache-2.0

//! A Varlink message as `atomos-varlink` reads it (§7: every parser
//! boundary; decision 0136): the JSON object of a call or a reply, its
//! fields those the protocol defines, each of its type, a method's or an
//! error's name an interface's followed by a member's.
//!
//! What reads is written again and reads back as itself; a call's method
//! splits into its interface and member.
//!
//! Checksums: none.

use atomos_varlink::message::{Message, read, split};

/// One run: read the input as one message.
fn exercise(data: &[u8]) {
    let Ok(message) = read(data) else {
        return;
    };
    let written = match &message {
        Message::Call(call) => {
            assert!(split(&call.method).is_some());
            call.json()
        }
        Message::Reply(reply) => {
            if let Some(error) = &reply.error {
                assert!(split(error).is_some());
            }
            reply.json()
        }
    };
    assert_eq!(read(&written).ok().as_ref(), Some(&message));
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
