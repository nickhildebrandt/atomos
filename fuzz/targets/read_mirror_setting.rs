// SPDX-License-Identifier: Apache-2.0

//! A build machine's word on where it reaches Debian's archives, as
//! `ATOMOS_MIRROR` and each `--mirror` give it (§7: every parser boundary,
//! decision 0155): words of `<archive>=<address>` between white space, each
//! archive one of Debian's atomos installs from, each address HTTP or HTTPS
//! with a host and no credentials, query or fragment, no archive twice.
//!
//! The reader answers or refuses, never panics, and a refusal -- which
//! reaches the build's log -- never repeats an `@`, `?` or `#`: what
//! credentials, a query or a fragment are written with -- nor, from a text
//! that has any of them, any word of its own. What it answers, written
//! back a word an archive, reads as itself; every address is one it reads
//! alone, with no trailing slash; and a file of each archive named is asked
//! of that mirror alone, under its address. A seed is both archives named,
//! a trailing slash, one of each refusal, and credentials -- with a `/`, an
//! `=` and a space in the password.

use atomos_engine::mirror::ARCHIVES;
use atomos_engine::mirror::choice::{Setting, read};

/// What a refusal quotes of its own: how a word is written, and what an
/// address starts with.
const OWN: [&str; 4] = [
    "<archive>=<address>",
    "debian=http://mirror.example/debian",
    "http://",
    "https://",
];

fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let named = match read(text) {
        Ok(named) => named,
        Err(refused) => {
            let said = refused.to_string();
            assert!(
                !said.contains(['@', '?', '#']),
                "a refusal that repeats what credentials, a query or a fragment are written with"
            );
            // Where the text has any of them, each word the refusal quotes
            // is withheld, an archive's name, or the refusal's own.
            if text.contains(['@', '?', '#']) {
                for quoted in said.split('`').skip(1).step_by(2) {
                    let scheme = quoted.strip_suffix("://***");
                    assert!(
                        quoted == "***"
                            || scheme.is_some_and(|scheme| {
                                !scheme.is_empty()
                                    && scheme.bytes().all(|byte| byte.is_ascii_alphabetic())
                            })
                            || ARCHIVES.contains(&quoted)
                            || OWN.contains(&quoted),
                        "a refusal that repeats a word of a text with credentials: {quoted}"
                    );
                }
            }
            return;
        }
    };
    let written = named
        .iter()
        .map(|(archive, address)| format!("{archive}={address}"))
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        read(&written).as_ref() == Ok(&named),
        "a setting read that does not read back as itself"
    );
    let mirrors = Setting {
        named: named.clone(),
        raced: None,
    }
    .named();
    for (archive, address) in &named {
        assert!(!address.ends_with('/'), "an address kept with its slash");
        assert!(
            read(&format!("{archive}={address}")).is_ok(),
            "an address read that does not read alone"
        );
        let path = format!("{archive}/dists/trixie/InRelease");
        assert!(
            mirrors.places(&path) == [format!("{address}/dists/trixie/InRelease")],
            "a named mirror that is not the one place its archive is asked"
        );
    }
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
        eprintln!("read_mirror_setting: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
