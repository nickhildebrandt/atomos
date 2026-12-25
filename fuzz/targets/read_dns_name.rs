// SPDX-License-Identifier: Apache-2.0

//! A DNS name as atomos-dns reads it (§7: every parser boundary; decision
//! 0271): from the wire, through compression pointers that each point
//! before the last, and before where names begin none (RFC 1035 section
//! 4.1.4, RFC 9267 section 2), at most 255 bytes and 128 pointers; from
//! its text (RFC 1035 section 5.1), escapes and all; and from a host name's
//! text (RFC 1123 section 2.1). The first byte says where names begin, the
//! second where the name starts; the rest is the bytes, which are also read
//! as text both ways. Whatever is read is within the bounds, and its text
//! names it again; a host name's text is that text exactly, and every label
//! of it a host label.
//!
//! Checksums: none.

use atomos_dns::name::{self, Name};

/// `name` is within RFC 1035's bounds, and its text names it again.
fn holds(name: &Name) {
    assert!(name.wire_length() <= 255, "{name}");
    assert!(name.labels().all(|label| (1..=63).contains(&label.len())));
    let again: Name = name.to_string().parse().expect("a name's text");
    assert_eq!(again.wire(), name.wire(), "{name}");
}

/// One run: the bytes as a name on the wire and as text.
fn exercise(data: &[u8]) {
    let [origin, at, bytes @ ..] = data else {
        return;
    };
    let (origin, at) = (usize::from(*origin), usize::from(*at));
    if let Ok((read, after)) = name::read(bytes, at, origin) {
        assert!(after > at && after <= bytes.len());
        holds(&read);
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        if let Ok(read) = text.parse::<Name>() {
            holds(&read);
        }
        if let Ok(host) = name::host(text) {
            holds(&host);
            assert_eq!(host.to_string(), text, "a host name's text kept");
            assert!(host.labels().all(name::is_host_label), "{text}");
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
        eprintln!("read_dns_name: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
