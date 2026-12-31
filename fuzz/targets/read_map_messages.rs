// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-ENV-9. Technique: fuzz. Oracle: invariant.
//! What the map service and its clients read of each other (decision 0325
//! point 7; §7: every parser boundary): the call `atomos-idmap` reads from
//! any process of any person's -- before it judges anything, with
//! `CAP_SETUID` and `CAP_SETGID` its own -- and the reply a client reads.
//! Any bytes are a call or a reply or none, never a panic; a call read is
//! the call it is read from, written again, and a refusal read is the reply
//! it is read from, written again.
//!
//! Checksums: none.

use atomos_idmap_interface::refusal::Refusal;
use atomos_idmap_interface::request;
use atomos_varlink::message::{self, Message};

/// One run: the bytes up to the first NUL read as a message.
fn exercise(data: &[u8]) {
    let first = data.split(|&byte| byte == 0).next().unwrap_or_default();
    match message::read(first) {
        Ok(Message::Call(call)) => {
            if let Ok(asked) = request::read(&call) {
                let again = request::call(asked.ids, &asked.extents);
                assert_eq!(
                    request::read(&again).ok(),
                    Some(asked),
                    "a call written again reads back"
                );
            }
        }
        Ok(Message::Reply(reply)) => {
            let refusal = Refusal::of(&reply);
            assert_eq!(
                Refusal::of(&refusal.reply()),
                refusal,
                "a refusal written again reads back"
            );
        }
        Err(_) => {}
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
