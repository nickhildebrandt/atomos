// SPDX-License-Identifier: Apache-2.0

//! `atomos-search-feed` as its socket unit runs it: it serves the connection
//! on its standard input and says to the journal what failed; any argument
//! is no command of it. It keeps its standard error as its journal, where an
//! entry is its priority, its message's name and its text.

use atomos_journal::message::Message;
use atomos_journal::message::search_feed::{
    SEARCH_FEED_CONNECTION_NOT_SERVED, SEARCH_FEED_NOT_STARTED,
};
use atomos_testkit::run::Run;

/// The one entry `out` said on its standard error, asserted of `message`
/// at the priority `level`: its text.
fn said_once(out: &std::process::Output, level: u8, message: &Message) -> String {
    let said = String::from_utf8_lossy(&out.stderr);
    let text = said
        .strip_prefix(&format!("<{level}>[{}] ", message.name))
        .and_then(|text| text.strip_suffix('\n'))
        .unwrap_or_else(|| panic!("one entry of {}: {said}", message.name));
    assert!(!text.contains('\n'), "{said}");
    text.to_owned()
}

#[test]
fn it_serves_its_standard_input_and_says_what_failed() {
    // A pipe where the socket unit passes a connection: no peer the kernel
    // can name.
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-search-feed"))
        .stdin("")
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    let text = said_once(&out, 4, &SEARCH_FEED_CONNECTION_NOT_SERVED);
    assert!(
        text.ends_with(&format!(
            ": the kernel could not say who connected: {}",
            std::io::Error::from_raw_os_error(88)
        )),
        "{text}"
    );
}

#[test]
fn anything_else_is_answered_with_how_it_is_run() {
    for arguments in [&["serve"][..], &["feed", "again"]] {
        let out = Run::new(env!("CARGO_BIN_EXE_atomos-search-feed"))
            .args(arguments)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        assert_eq!(
            said_once(&out, 3, &SEARCH_FEED_NOT_STARTED),
            "usage: atomos-search-feed (its socket unit runs it, a connection on standard input)"
        );
    }
}
