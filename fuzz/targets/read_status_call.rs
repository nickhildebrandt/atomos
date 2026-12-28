// SPDX-License-Identifier: Apache-2.0

//! What reaches the status interface on its socket (§7: every parser
//! boundary; decision 0302): a connection's bytes, its messages apart by
//! NUL, each read by `atomos_node::status::interface::read` -- what any
//! user of the machine may send the agent that holds root's values.
//!
//! What reads is a call within every bound the interface states -- never
//! both one way and more, a row selected only where it is one of an item
//! for each subject -- and the call written again reads as the same
//! request.
//!
//! Checksums: none.

use atomos_node::status::interface::{Called, Request, Selection, read};
use atomos_varlink::message::{self, Message};

/// The bounds a request read holds to.
fn bounded(called: &Called) {
    assert!(!(called.more && called.oneway));
    if let Request::Get(selection) | Request::Subscribe(selection) = &called.request {
        match selection {
            Selection::Whole | Selection::Category(_) | Selection::Item(_) => {}
            Selection::Row(spec) => assert!(spec.subject.is_some()),
        }
    }
}

/// One run: each message of the input read.
fn exercise(data: &[u8]) {
    for piece in data.split(|byte| *byte == 0) {
        let Ok(called) = read(piece) else {
            continue;
        };
        bounded(&called);
        let Ok(Message::Call(call)) = message::read(piece) else {
            panic!("a call read is a Varlink call");
        };
        assert_eq!(read(&call.json()).ok().as_ref(), Some(&called));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
