// SPDX-License-Identifier: Apache-2.0

//! A tier's view of a status as the agent answers it on
//! `de.ts13.atomos.Status` and `atomos status` reads it back (§7: every
//! parser boundary; decision 0302, REQ-STATUS-16): any JSON is read as one
//! status or refused, never a panic.
//!
//! What reads is a status whose view, made again, is the very JSON read --
//! nothing of the input dropped or added -- and whose summary its items
//! make.
//!
//! Checksums: none.

use atomos_catalogue::runtime::entries::entry;
use atomos_status::wire::{read, view};

/// One run: the input, where it is JSON, read as a view.
fn exercise(data: &[u8]) {
    let Ok(json) = atomos_json::from_slice::<atomos_json::Value>(data) else {
        return;
    };
    let Ok(status) = read(json.clone(), entry) else {
        return;
    };
    let Ok(again) = view(&status) else {
        panic!("a status read is written");
    };
    assert_eq!(again, json);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
