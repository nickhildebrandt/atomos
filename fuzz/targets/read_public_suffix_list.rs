// SPDX-License-Identifier: Apache-2.0

//! What the DHCPv4 client refuses a public suffix as a search domain by
//! (M21.8), and the time service tells a server's operator by (decision
//! 0207) -- §7: every parser boundary: the Public Suffix List, as Debian's
//! publicsuffix package installs it -- its rules, wildcards and exceptions,
//! comments, names in Unicode written as punycode. The package's maintainer
//! or a mirror writes it; the reading ends in the list or in an error.
//!
//! Every rule of a list read that is a name is looked up as a public
//! suffix, and its registrable domain -- a time server's operator
//! (decision 0207) -- is found, which is always an ending of the name.
//!
//! Checksums: none.


/// One run: the bytes as the list's text.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(list) = atomos_publicsuffix::read(text) else {
        return;
    };
    for line in text.lines() {
        let name = line.trim();
        let _ = list.is_public_suffix(name);
        if let Some(domain) = list.registrable(name) {
            let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
            assert!(
                name == domain || name.ends_with(&format!(".{domain}")),
                "{domain} of {name}"
            );
        }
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
        eprintln!("read_public_suffix_list: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
