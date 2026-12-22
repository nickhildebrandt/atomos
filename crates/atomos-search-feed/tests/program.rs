// SPDX-License-Identifier: Apache-2.0

//! `atomos-search-feed` as its socket unit runs it: it serves the connection
//! on its standard input and says to the journal what failed; any argument
//! is no command of it.

use atomos_testkit::run::Run;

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
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.starts_with(
            "<4>atomos-search-feed: the kernel could not say who connected: Socket operation on \
             non-socket (os error 88)"
        ),
        "{said}"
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
            String::from_utf8_lossy(&out.stderr),
            "<3>atomos-search-feed: usage: atomos-search-feed (its socket unit runs it, a \
             connection on standard input)\n"
        );
    }
}
