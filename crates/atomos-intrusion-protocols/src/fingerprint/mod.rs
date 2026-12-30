// SPDX-License-Identifier: Apache-2.0

//! The fingerprints a rule names a TLS peer by: the strings of JA3 and JA3S
//! (Salesforce's, BSD-3-Clause) and JA4's (BSD-3-Clause), each as its
//! specification writes it. JA4+ -- JA4S and the others -- is under its
//! authors' own licence, no free one, and is not built.
//!
//! JA3's and JA3S's hash is the MD5 of their string, which decision 0074
//! lets no crate but `atomos-cryptography` compute and lists for no such
//! purpose: until a row of its list allows it (asked by this block,
//! 2026-12-28), the strings are what is given, and the rules that name the
//! hash are refused and counted where the rules are read. JA4's hashes are
//! SHA-256 cut to 48 bits, an identifier and no protection (the standard's
//! EX-9).

use std::fmt::Write as _;

use atomos_cryptography::digest;

use crate::tls::hello::{ClientHello, ServerHello, grease};

/// What carried a hello, JA4's first character.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Carrier {
    /// TLS over TCP: `t`.
    Tcp,
    /// QUIC's Initial (RFC 9001): `q`.
    Quic,
}

/// `values` without RFC 8701's, each in decimal, apart by `-`.
fn decimal(values: impl IntoIterator<Item = u16>) -> String {
    values
        .into_iter()
        .filter(|value| !grease(*value))
        .map(|value| value.to_string())
        .collect::<Vec<_>>()
        .join("-")
}

/// JA3's string of a client's hello: its `legacy_version`, cipher suites,
/// extensions' types, groups and point formats, each in decimal and in the
/// hello's order, the values of a list apart by `-` and the lists by `,`,
/// every value RFC 8701 reserves left out (`ja3.string`).
#[must_use]
pub fn ja3(hello: &ClientHello) -> String {
    format!(
        "{},{},{},{},{}",
        hello.legacy_version,
        decimal(hello.ciphers.iter().copied()),
        decimal(hello.extensions.iter().map(|extension| extension.kind)),
        decimal(hello.groups()),
        hello
            .point_formats()
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join("-"),
    )
}

/// JA3S's string of a server's hello: its `legacy_version`, the cipher
/// suite it chose and its extensions' types, written as [`ja3`] writes
/// them (`ja3s.string`).
#[must_use]
pub fn ja3s(hello: &ServerHello) -> String {
    format!(
        "{},{},{}",
        hello.legacy_version,
        hello.cipher,
        decimal(hello.extensions.iter().map(|extension| extension.kind)),
    )
}

/// JA4's two characters of a TLS version: what its specification names
/// each version it knows by, `00` for any other.
fn version(version: u16) -> &'static str {
    match version {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        0x0002 => "s2",
        0xfeff => "d1",
        0xfefd => "d2",
        0xfefc => "d3",
        _ => "00",
    }
}

/// A count as JA4 writes it: two decimal digits, 99 at most.
fn count(count: usize) -> String {
    format!("{:02}", count.min(99))
}

/// `values` as four lower-case hexadecimal digits each, apart by commas.
fn hexadecimal(values: &[u16]) -> String {
    let mut text = String::with_capacity(values.len() * 5);
    for (at, value) in values.iter().enumerate() {
        if at > 0 {
            text.push(',');
        }
        // A `String` takes every write.
        let _ = write!(text, "{value:04x}");
    }
    text
}

/// JA4's hash of `text`: the first twelve hexadecimal digits of its
/// SHA-256, or twelve zeros where `text` is empty.
fn truncated(text: &str) -> String {
    if text.is_empty() {
        return "000000000000".to_owned();
    }
    atomos_hexadecimal::encode(&digest::shared(digest::Shared::Ja4, text.as_bytes())[..6])
}

/// JA4's two characters of the first protocol a client offers by ALPN:
/// its first and last character where both are ASCII letters or digits,
/// else the first and last digit of its hexadecimal form; `00` where it
/// offers none.
fn protocol(hello: &ClientHello) -> String {
    let protocols = hello.protocols();
    let Some(first) = protocols.first().filter(|first| !first.is_empty()) else {
        return "00".to_owned();
    };
    let (head, tail) = (first[0], first[first.len() - 1]);
    if head.is_ascii_alphanumeric() && tail.is_ascii_alphanumeric() {
        return [char::from(head), char::from(tail)].iter().collect();
    }
    format!("{:x}{:x}", head >> 4, tail & 0x0f)
}

/// JA4's fingerprint of a client's hello carried by `carrier`
/// (`ja4.hash`): `t13d1516h2_8daaf6152771_e5627efa2ab1` -- the carrier;
/// the highest version it offers, by `supported_versions` where it sends
/// the extension, else its `legacy_version`; `d` where it names a server,
/// `i` where not; how many cipher suites and extensions; the first ALPN
/// protocol's two characters; then the hashes of its cipher suites,
/// sorted, and of its extensions' types, sorted, without the server name's
/// and ALPN's, followed by its signature algorithms in their order -- every
/// value RFC 8701 reserves left out.
#[must_use]
pub fn ja4(hello: &ClientHello, carrier: Carrier) -> String {
    let offered: Vec<u16> = hello
        .versions()
        .into_iter()
        .filter(|value| !grease(*value))
        .collect();
    let highest = offered
        .iter()
        .copied()
        .max()
        .unwrap_or(hello.legacy_version);
    let mut ciphers: Vec<u16> = hello
        .ciphers
        .iter()
        .copied()
        .filter(|value| !grease(*value))
        .collect();
    let kinds: Vec<u16> = hello
        .extensions
        .iter()
        .map(|extension| extension.kind)
        .filter(|value| !grease(*value))
        .collect();
    let named = if hello.extension(crate::tls::hello::SERVER_NAME).is_some() {
        'd'
    } else {
        'i'
    };
    let first = format!(
        "{}{}{}{}{}{}",
        match carrier {
            Carrier::Tcp => 't',
            Carrier::Quic => 'q',
        },
        version(highest),
        named,
        count(ciphers.len()),
        count(kinds.len()),
        protocol(hello),
    );
    ciphers.sort_unstable();
    let mut hashed: Vec<u16> = kinds
        .into_iter()
        .filter(|kind| *kind != crate::tls::hello::SERVER_NAME && *kind != crate::tls::hello::ALPN)
        .collect();
    hashed.sort_unstable();
    let algorithms: Vec<u16> = hello
        .signature_algorithms()
        .into_iter()
        .filter(|value| !grease(*value))
        .collect();
    let mut extensions = hexadecimal(&hashed);
    if !algorithms.is_empty() {
        extensions.push('_');
        extensions.push_str(&hexadecimal(&algorithms));
    }
    format!(
        "{first}_{}_{}",
        truncated(&hexadecimal(&ciphers)),
        truncated(&extensions),
    )
}

#[cfg(test)]
mod tests;
