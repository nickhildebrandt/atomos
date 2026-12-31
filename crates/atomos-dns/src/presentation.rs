// SPDX-License-Identifier: Apache-2.0

//! A record as text (RFC 1035 section 5.1): the line a zone file holds and
//! Unbound's `local-data` reads -- `<owner> <ttl> <class> <type> <data>`,
//! every name written whole, with its final dot, so that no origin is added
//! to it.
//!
//! A name's label is written as its bytes where each is an ASCII letter, a
//! digit, `-` or `_`, and every other byte as `\DDD` (section 5.1): no
//! character a zone file's reader takes for a separator, a comment or a
//! quote is ever written as itself. A type and a class are written by
//! their mnemonics where there is one, and as `TYPE<n>` and `CLASS<n>`
//! where there is none; data of a type this crate does not read into its
//! fields, as RFC 3597 section 5's `\# <length> <hexadecimal>`.

use std::fmt::Write as _;

use crate::message::{
    CLASS_ANY, CLASS_IN, CLASS_NONE, Data, Record, TYPE_A, TYPE_AAAA, TYPE_ANY, TYPE_CNAME,
    TYPE_DNSKEY, TYPE_MX, TYPE_NS, TYPE_NSEC, TYPE_OPT, TYPE_PTR, TYPE_RRSIG, TYPE_SOA, TYPE_SRV,
    TYPE_TLSA, TYPE_TSIG, TYPE_TXT,
};
use crate::name::Name;

/// `name` written whole, with its final dot: the root as `.`.
#[must_use]
pub fn absolute(name: &Name) -> String {
    if name.is_root() {
        return ".".to_owned();
    }
    format!("{}.", text(name))
}

/// `name` as one word of text, without a final dot: its labels joined by
/// dots, each byte that is no ASCII letter, digit, `-` or `_` as `\DDD`;
/// the root as `.`. What a command takes as a name, where a final dot would
/// be one more character to read.
#[must_use]
pub fn text(name: &Name) -> String {
    if name.is_root() {
        return ".".to_owned();
    }
    let mut out = String::new();
    for (index, label) in name.labels().enumerate() {
        if index > 0 {
            out.push('.');
        }
        for &byte in label {
            if byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_' {
                out.push(char::from(byte));
            } else {
                let _ = write!(out, "\\{byte:03}");
            }
        }
    }
    out
}

/// A type's mnemonic, or `TYPE<n>` where it has none this crate knows (RFC
/// 3597 section 5).
#[must_use]
pub fn kind(kind: u16) -> String {
    let mnemonic = match kind {
        TYPE_A => "A",
        TYPE_NS => "NS",
        TYPE_CNAME => "CNAME",
        TYPE_SOA => "SOA",
        TYPE_PTR => "PTR",
        TYPE_MX => "MX",
        TYPE_TXT => "TXT",
        TYPE_AAAA => "AAAA",
        TYPE_SRV => "SRV",
        TYPE_OPT => "OPT",
        TYPE_RRSIG => "RRSIG",
        TYPE_NSEC => "NSEC",
        TYPE_DNSKEY => "DNSKEY",
        TYPE_TLSA => "TLSA",
        TYPE_TSIG => "TSIG",
        TYPE_ANY => "ANY",
        other => return format!("TYPE{other}"),
    };
    mnemonic.to_owned()
}

/// A class's mnemonic, or `CLASS<n>` where it has none this crate knows
/// (RFC 3597 section 5).
#[must_use]
pub fn class(class: u16) -> String {
    let mnemonic = match class {
        CLASS_IN => "IN",
        CLASS_NONE => "NONE",
        CLASS_ANY => "ANY",
        other => return format!("CLASS{other}"),
    };
    mnemonic.to_owned()
}

/// `record` as one line of a zone file: `<owner>. <ttl> <class> <type>
/// <data>`, without a line's end.
#[must_use]
pub fn record(record: &Record) -> String {
    let mut out = format!(
        "{} {} {} {} ",
        absolute(&record.name),
        record.ttl,
        class(record.class),
        kind(record.kind())
    );
    match &record.data {
        Data::Address4(address) => {
            let _ = write!(out, "{address}");
        }
        Data::Address6(address) => {
            let _ = write!(out, "{address}");
        }
        Data::NameServer(name) | Data::CanonicalName(name) | Data::Pointer(name) => {
            out.push_str(&absolute(name));
        }
        Data::StartOfAuthority {
            primary,
            mailbox,
            serial,
            refresh,
            retry,
            expire,
            minimum,
        } => {
            let _ = write!(
                out,
                "{} {} {serial} {refresh} {retry} {expire} {minimum}",
                absolute(primary),
                absolute(mailbox)
            );
        }
        // No string at all, which no zone file's TXT line can say (RFC 1035
        // section 3.3.14: one or more): its data, empty, in the generic form.
        Data::Text(strings) if strings.is_empty() => out.push_str(&generic(&[])),
        Data::Text(strings) => {
            let quoted: Vec<String> = strings.iter().map(|string| quoted(string)).collect();
            out.push_str(&quoted.join(" "));
        }
        Data::Service {
            priority,
            weight,
            port,
            target,
        } => {
            let _ = write!(out, "{priority} {weight} {port} {}", absolute(target));
        }
        Data::TransactionSignature(signature) => {
            // No zone file holds one (RFC 8945 section 4.2): its fields in
            // the order section 4.2 lays them, but the two lengths, its MAC
            // and other data in hexadecimal.
            let _ = write!(
                out,
                "{} {} {} {} {} {} {}",
                absolute(&signature.algorithm),
                signature.signed,
                signature.fudge,
                hexadecimal(&signature.mac),
                signature.original_id,
                signature.error,
                hexadecimal(&signature.other)
            );
        }
        Data::Other { data, .. } => out.push_str(&generic(data)),
    }
    out
}

/// `string` of a TXT record in double quotes: printable ASCII as itself, a
/// quote and a backslash after a backslash, every other byte as `\DDD`.
fn quoted(string: &[u8]) -> String {
    let mut out = String::from("\"");
    for &byte in string {
        match byte {
            b'"' | b'\\' => {
                out.push('\\');
                out.push(char::from(byte));
            }
            b' '..=b'~' => out.push(char::from(byte)),
            _ => {
                let _ = write!(out, "\\{byte:03}");
            }
        }
    }
    out.push('"');
    out
}

/// `data` in RFC 3597 section 5's generic form: `\#`, its length, and its
/// bytes in hexadecimal.
fn generic(data: &[u8]) -> String {
    if data.is_empty() {
        return "\\# 0".to_owned();
    }
    format!("\\# {} {}", data.len(), hexadecimal(data))
}

/// `data`'s bytes in lower-case hexadecimal, two digits each; `-` for none,
/// so that a field is never an empty word.
fn hexadecimal(data: &[u8]) -> String {
    if data.is_empty() {
        return "-".to_owned();
    }
    atomos_hexadecimal::encode(data)
}
