// SPDX-License-Identifier: GPL-3.0-or-later

//! The directory a shell in the Console's terminal reports (OSC 7, a
//! `file:` URI), read by `atomos-console-model` before the window shows it
//! and a new tab starts in it: text any program on any machine the shell
//! reached chose (§7: every parser boundary). A directory read is an
//! absolute path that climbs nowhere, under the bound, and its host is a
//! host's name or nothing.
//!
//! Checksums: none.

use std::path::{Component, Path};

use atomos_console_model::location::{self, Location};

/// One run: the URI read, and a directory held to what a tab may start in.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(read) = Location::read(text) else {
        return;
    };
    let path = read.path();
    assert!(path.is_absolute(), "{path:?}");
    assert!(
        path.components()
            .all(|component| matches!(component, Component::RootDir | Component::Normal(_))),
        "{path:?} climbs or stays"
    );
    assert!(path.as_os_str().len() <= location::MAX_LENGTH);
    assert!(read.host().len() <= location::MAX_HOST);
    assert!(
        !read
            .host()
            .chars()
            .any(|character| character.is_ascii_uppercase())
    );
    let _ = read.is_local("machine");
    let shown = read.abbreviated(Path::new("/home/person"));
    assert!(
        shown.starts_with('~') || shown.starts_with('/'),
        "{shown:?}"
    );
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_console_location: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
