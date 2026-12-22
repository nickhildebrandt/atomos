// SPDX-License-Identifier: Apache-2.0

//! A program whose unit hands its standard error to the console as well
//! keeps the stream: its process's journal is text on standard error, made
//! so before its first entry, and only then (decision 0256).

use atomos_journal::{Priority, keep_the_stream, say};

#[test]
fn the_stream_is_kept_only_where_it_is_asked_for_before_the_first_entry() {
    assert!(keep_the_stream(), "asked for first, the stream is kept");
    say(Priority::Info, "said on standard error, as text");
    assert!(!keep_the_stream(), "the process's journal is made once");
}
