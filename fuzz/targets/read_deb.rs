// SPDX-License-Identifier: Apache-2.0

//! A Debian package, as `deb::read` lists it (§7: every parser boundary):
//! the `ar` archive and the form its `data.tar` is in, which it reaches
//! through `deb::contents` -- what an environment's layer zero and the
//! rescue shell take a package apart with -- and the tar under it, for what
//! each file it installs says of its kind, mode and owners. `read` itself
//! is the lister the tests of atomos's own `.deb` writer hold its packages
//! to.
//!
//! The reader answers or refuses, never panics, and stops. A seed is a
//! package `dpkg-deb` built in each form it writes, or one cut short.

fn exercise(data: &[u8]) {
    let _ = atomos_engine::deb::read(data);
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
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
        eprintln!("read_deb: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
