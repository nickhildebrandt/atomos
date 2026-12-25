// SPDX-License-Identifier: Apache-2.0

//! A build machine's word on its mirrors of Debian's archives,
//! `ATOMOS_MIRROR`, as every build reads it (§7: every parser boundary;
//! decision 0357): words of `<archive>=<address>` between white space.
//!
//! The reader answers or refuses, never panics, and stops. What it answers
//! names only Debian's archives atomos installs from, each once, at an
//! HTTP or HTTPS address with a host and no credentials, query or
//! fragment, its trailing slash gone; and a file's places there are under
//! that address. What it refuses says nothing of a text that holds
//! credentials, a query or a fragment: the refusal reaches the build's log.
//! Its seeds are a mirror of each archive, one with a password, and one
//! archive named twice.
//!
//! Checksums: none.

fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    match atomos_engine::mirror::race::read(text) {
        Ok(named) => {
            for (archive, address) in &named {
                assert!(
                    atomos_engine::mirror::ARCHIVES.contains(&archive.as_str()),
                    "an archive atomos does not install from taken"
                );
                let rest = address
                    .strip_prefix("http://")
                    .or_else(|| address.strip_prefix("https://"))
                    .expect("an address of HTTP or HTTPS");
                assert!(
                    !rest.is_empty()
                        && !rest.starts_with('/')
                        && !rest.ends_with('/')
                        && !rest.contains(['@', '?', '#'])
                        && rest.bytes().all(|byte| byte.is_ascii_graphic()),
                    "an address no mirror is reached at taken"
                );
                let path = format!("{archive}/dists/trixie/InRelease");
                let mirrors = atomos_engine::mirror::race::Setting {
                    named: named.clone(),
                    country: None,
                }
                .mirrors();
                assert_eq!(
                    mirrors.places(&path),
                    [format!("{address}/dists/trixie/InRelease")],
                    "a named mirror that does not stand alone"
                );
            }
        }
        Err(refused) => {
            if text.contains(['@', '?', '#']) {
                assert!(
                    !refused.to_string().contains(['@', '?', '#']),
                    "a refusal that shows what a text with credentials holds"
                );
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
