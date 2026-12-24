// SPDX-License-Identifier: GPL-3.0-or-later

//! What the Document Scanner reads from the scan service (§7: every parser
//! boundary; decision 0224): a reply on its connection to
//! `de.ts13.atomos.Scanner`, read as Varlink by `atomos_varlink::message::read`
//! and, where it is a reply, by the reader the first byte picks of
//! `atomos-scanner-interface`'s `reply`: `0` the scanners listed,
//! `1` a scanner's capabilities, `2` a scan's progress, `3` a key
//! confirmed. What is checked, beside no panic: a reply that names an
//! error is a refusal whatever it is read as -- the same refusal from each
//! reader -- and a reply that names none is a key confirmed.
//!
//! Checksums: none.

use atomos_scanner_interface::reply;
use atomos_varlink::message::{self, Message};

/// One run: the first byte picks the reader, the rest is the reply.
fn exercise(data: &[u8]) {
    let Some((&which, input)) = data.split_first() else {
        return;
    };
    let Ok(Message::Reply(reply)) = message::read(input) else {
        return;
    };
    let confirmed = reply::confirmed(&reply);
    assert_eq!(
        confirmed.is_ok(),
        reply.error.is_none(),
        "only a reply without an error confirms"
    );
    let refused = confirmed.err();
    let read = match which % 4 {
        0 => reply::scanners(&reply).err(),
        1 => reply::capabilities(&reply).err(),
        2 => reply::progress(&reply).err(),
        _ => refused.clone(),
    };
    if reply.error.is_some() {
        assert_eq!(read, refused, "a refusal is the same whatever reads it");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
