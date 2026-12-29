// SPDX-License-Identifier: Apache-2.0

//! Whether a text holds a private key: the one judgement of it, which the
//! image's audit refuses by, the test daemon reports a leak by, the
//! configuration calls a pasted key out by and a variable's value is
//! refused by -- and whose kinds the scan of the repository finds (its
//! feature `scan`). A QEMU test's journal is withheld from where an armour
//! of a key's label opens, wherever it stands ([`armour_opened`]): a reader
//! that withholds rather than refuses takes a mention for a key.
//!
//! A key is known by the form its own file gives it, each the kind's
//! standard:
//!
//! - **An armour whose label ends `PRIVATE KEY`** (RFC 7468): PKCS #8's
//!   (§10) and its encrypted form (§11), PKCS #1's RSA key, SEC 1's EC key,
//!   a DSA key -- OpenSSL's traditional labels --, OpenSSH's own
//!   (`PROTOCOL.key`), and every other label so ending.
//! - **OpenPGP's armour of a secret key**, `PGP PRIVATE KEY BLOCK` (RFC 9580
//!   §6.2).
//! - **An age identity**: `AGE-SECRET-KEY-1` and 58 characters, the key's 32
//!   bytes in Bech32 and its checksum, as `age-keygen` writes it.
//! - **`PuTTY`'s key file**, by its first line: `PuTTY-User-Key-File-`, its
//!   version, `: ` and the key's algorithm.
//!
//! A key is told from a mention of the words -- a script searching for
//! them, a parser's constant in its quotes, a sentence about the header --
//! by where its opening stands and by its body. An armour's opening line,
//! `-----BEGIN <label>-----`, counts where
//!
//! 1. it stands alone on its line, white space aside: the line it is in a
//!    key's file;
//! 2. its body follows it, as the scan finds one: after white space, line
//!    feeds or a line feed's escape (`\n` in a JSON string or a source's
//!    literal, its backslash escaped again in a string a string holds) and
//!    the armour's headers (`Proc-Type: ...`), 40 characters of Base64 -- a
//!    key flattened onto one line, its headers with it, a key a JSON
//!    document holds, a key after a public key's comment;
//! 3. it ends its line after words of a program's own, and the next line
//!    that is not blank is a body's -- Base64 alone, or an armour's header
//!    -- or there is none: a key a program writes after a word of its own,
//!    which a journal keeps a line an entry;
//! 4. it is the first opening of a line that ends with a private key's
//!    label and its dashes, and begins that line or stands before the
//!    closing (`-----END <label>-----`) that ends it: an armour written on
//!    one line, whatever its body.
//!
//! `PuTTY`'s first line counts where it begins its line. An age identity
//! needs no anchor: its 58 characters after the prefix are a form no
//! mention has, and it is a key wherever it stands -- in quotes, after `=`
//! -- as the scan finds it.
//!
//! A line ends at a line feed or a NUL, as a binary's strings end; white
//! space is ASCII's as Python's `str.isspace` counts it, the scan's, a `\r`
//! before a line feed among it. The text is bytes: a key is ASCII, so one is
//! found in text of any encoding that writes ASCII as itself, and in the
//! beginning of a binary that carries one ([`private_key_in_file`]). The
//! search is linear in the text, each form's first bytes found by `memchr`'s
//! vectorised search, every look around an opening ending at the next one.

use std::fmt;

use memchr::memmem;

/// What opens an armour, PEM's (RFC 7468 §2) and OpenPGP's (RFC 9580 §6.2),
/// before its label.
const ARMOUR_BEGINS: &[u8] = b"-----BEGIN ";

/// What closes an armour's label.
const DASHES: &[u8] = b"-----";

/// What opens an armour's last line (RFC 7468 §2), before its label.
const ARMOUR_ENDS: &[u8] = b"-----END ";

/// How a line that ends with a private key's PEM label and its dashes ends.
const PRIVATE_KEY_ENDS: &[u8] = b"PRIVATE KEY-----";

/// How a line that ends with OpenPGP's label of a secret key and its dashes
/// ends.
const OPENPGP_ENDS: &[u8] = b"PGP PRIVATE KEY BLOCK-----";

/// What `PuTTY`'s key file's last line begins with: the key's MAC.
const PUTTY_ENDS: &[u8] = b"Private-MAC: ";

/// What every private key's PEM label ends with.
const PRIVATE_KEY_LABEL: &[u8] = b"PRIVATE KEY";

/// OpenPGP's label of a transferable secret key (RFC 9580 §6.2).
const OPENPGP_LABEL: &[u8] = b"PGP PRIVATE KEY BLOCK";

/// How many characters of Base64 after an opening are a body, as the scan
/// counts them: a key's lines are 64 (PEM) or 70 (OpenSSH, OpenPGP)
/// characters, and no word of a sentence is 40.
const BODY: usize = 40;

/// What an age identity begins with: Bech32's human-readable part,
/// `AGE-SECRET-KEY-`, and its separator, upper case as `age-keygen` writes
/// it.
pub(crate) const AGE_PREFIX: &str = "AGE-SECRET-KEY-1";

/// How many characters follow [`AGE_PREFIX`]: an X25519 key's 32 bytes in
/// Bech32's five bits a character (52) and its checksum (6).
pub(crate) const AGE_BODY: usize = 58;

/// The characters of an age identity's body, as a character class's body
/// of the scan's expression: the digits and the upper-case letters, a
/// superset of Bech32's 32. The same set as [`is_age_character`].
#[cfg(feature = "scan")]
pub(crate) const AGE_CHARACTERS: &str = "0-9A-Z";

/// What `PuTTY`'s key file begins with, before its version (`PuTTY`'s
/// `sshpubk.c`, which reads versions 1 to 3).
const PUTTY_BEGINS: &[u8] = b"PuTTY-User-Key-File-";

/// What stands between `PuTTY`'s version and the key's algorithm.
const PUTTY_SEPARATOR: &[u8] = b": ";

/// UTF-8's byte order mark, which an editor may write before a file's
/// first line.
const BYTE_ORDER_MARK: &[u8] = b"\xEF\xBB\xBF";

/// How much of a file's beginning says whether it is text: a binary has a
/// NUL in it, and a key in text form has none anywhere.
pub const BEGINNING: usize = 256;

/// The kind of a private key a text holds, by the form its file gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// PKCS #8's armour, `PRIVATE KEY` (RFC 5958; RFC 7468 §10).
    Pkcs8,
    /// PKCS #8's encrypted armour, `ENCRYPTED PRIVATE KEY` (RFC 7468 §11).
    EncryptedPkcs8,
    /// PKCS #1's RSA key, `RSA PRIVATE KEY`, OpenSSL's traditional armour.
    Rsa,
    /// SEC 1's elliptic-curve key, `EC PRIVATE KEY` (RFC 5915).
    Ec,
    /// A DSA key, `DSA PRIVATE KEY`, OpenSSL's traditional armour.
    Dsa,
    /// OpenSSH's own armour, `OPENSSH PRIVATE KEY` (OpenSSH's
    /// `PROTOCOL.key`).
    OpenSsh,
    /// An armour of another label that ends `PRIVATE KEY`.
    OtherPem,
    /// OpenPGP's armour of a transferable secret key, `PGP PRIVATE KEY
    /// BLOCK` (RFC 9580 §6.2).
    OpenPgp,
    /// An age identity, `AGE-SECRET-KEY-1` and its Bech32 body.
    Age,
    /// `PuTTY`'s key file, `PuTTY-User-Key-File-` and its version.
    Putty,
}

impl Kind {
    /// The kind of an armour labelled `label`, the text between
    /// `-----BEGIN ` and the `-----` after it; `None` where it is no private
    /// key's -- a certificate's, a public key's, OpenPGP's public key's --
    /// or no label: one that runs past a line's end or holds the dashes
    /// that end one.
    pub(crate) fn of_label(label: &[u8]) -> Option<Self> {
        if label.iter().copied().any(is_line_end) || memmem::find(label, DASHES).is_some() {
            return None;
        }
        if label == OPENPGP_LABEL {
            return Some(Self::OpenPgp);
        }
        let named = label.strip_suffix(PRIVATE_KEY_LABEL)?;
        Some(match named {
            b"" => Self::Pkcs8,
            b"ENCRYPTED " => Self::EncryptedPkcs8,
            b"RSA " => Self::Rsa,
            b"EC " => Self::Ec,
            b"DSA " => Self::Dsa,
            b"OPENSSH " => Self::OpenSsh,
            _ => Self::OtherPem,
        })
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Pkcs8 => "a PKCS #8 private key",
            Self::EncryptedPkcs8 => "an encrypted PKCS #8 private key",
            Self::Rsa => "an RSA private key (PKCS #1)",
            Self::Ec => "an elliptic-curve private key (SEC 1)",
            Self::Dsa => "a DSA private key",
            Self::OpenSsh => "an OpenSSH private key",
            Self::OtherPem => "a PEM private key",
            Self::OpenPgp => "an OpenPGP secret key",
            Self::Age => "an age identity",
            Self::Putty => "a PuTTY private key",
        })
    }
}

/// The private key `text` holds, the kind of the first in it; `None` where
/// it holds none. See the module for the forms and where each counts.
///
/// ```
/// use atomos_secret_patterns::{Kind, private_key};
///
/// let opening = ["-----BEGIN ", "OPENSSH PRIVATE KEY-----"].concat();
/// let file = format!("{opening}\nb3BlbnNzaC1rZXktdjE\n");
/// assert_eq!(private_key(file.as_bytes()), Some(Kind::OpenSsh));
///
/// let script = format!("grep -q -- '{opening}' \"$1\"\n");
/// assert_eq!(private_key(script.as_bytes()), None);
/// ```
#[must_use]
pub fn private_key(text: &[u8]) -> Option<Kind> {
    let armour = armour_openings(text).next();
    let one_line = one_line_armours(text).next();
    let age = age_identities(text).next().map(|start| (start, Kind::Age));
    let putty = putty_headers(text).next().map(|start| (start, Kind::Putty));
    first_of([armour, one_line, age, putty])
}

/// The kind of the candidate that starts first.
fn first_of<const N: usize>(candidates: [Option<(usize, Kind)>; N]) -> Option<Kind> {
    candidates
        .into_iter()
        .flatten()
        .min_by_key(|(start, _)| *start)
        .map(|(_, kind)| kind)
}

/// The private key a file whose contents are `contents` holds: the whole of
/// a text as [`private_key`] judges it, and the [`BEGINNING`] of a binary
/// alone -- one with a NUL there --, as a library that reads keys carries
/// the words as a constant further on. In a binary's beginning, where a key
/// is no text with lines, the words an armour's line of a private key ends
/// with are one wherever they stand (`PRIVATE KEY-----`, `PGP PRIVATE KEY
/// BLOCK-----`), of the kind of the first opening of a key's label there.
/// A reader that reads a file in parts reads its beginning first and the
/// rest only where it holds no NUL.
#[must_use]
pub fn private_key_in_file(contents: &[u8]) -> Option<Kind> {
    let beginning = &contents[..contents.len().min(BEGINNING)];
    if !beginning.contains(&0) {
        return private_key(contents);
    }
    private_key(beginning).or_else(|| {
        let named = memmem::find(beginning, PRIVATE_KEY_ENDS).is_some()
            || memmem::find(beginning, OPENPGP_ENDS).is_some();
        named.then(|| {
            key_openings(beginning)
                .next()
                .map_or(Kind::OtherPem, |(_, _, kind)| kind)
        })
    })
}

/// The armour of a private key `text` opens, wherever in it it stands: the
/// kind of the first opening whose label is a key's, or of `PuTTY`'s first
/// line. No place rule tells a mention from a key here: for a reader that
/// withholds what follows an opening rather than refusing it, as the test
/// kit withholds a program's journal lines until [`armour_closed`].
#[must_use]
pub fn armour_opened(text: &[u8]) -> Option<Kind> {
    let armour = key_openings(text)
        .next()
        .map(|(start, _, kind)| (start, kind));
    let putty = putty_forms(text).next().map(|start| (start, Kind::Putty));
    first_of([armour, putty])
}

/// Whether `text` holds an armour's last line: an armour's closing
/// (`-----END `), or `PuTTY`'s key file's MAC (`Private-MAC: `).
#[must_use]
pub fn armour_closed(text: &[u8]) -> bool {
    memmem::find(text, ARMOUR_ENDS).is_some() || memmem::find(text, PUTTY_ENDS).is_some()
}

/// Every opening in `text` whose label is a private key's, wherever it
/// stands, each as where it starts, where it ends and its kind, in order.
/// Each label is searched for up to the next dashes, which come at the next
/// opening at the latest: linear in the text.
fn key_openings(text: &[u8]) -> impl Iterator<Item = (usize, usize, Kind)> + '_ {
    memmem::find_iter(text, ARMOUR_BEGINS).filter_map(|start| {
        let label_start = start + ARMOUR_BEGINS.len();
        let label_end = label_start + memmem::find(&text[label_start..], DASHES)?;
        let kind = Kind::of_label(&text[label_start..label_end])?;
        Some((start, label_end + DASHES.len(), kind))
    })
}

/// Every opening of a private key's armour in `text` that counts in the
/// module's first three places, each as where it starts and its kind, in
/// order. Each look around an opening ends at the next opening: linear in
/// the text.
fn armour_openings(text: &[u8]) -> impl Iterator<Item = (usize, Kind)> + '_ {
    key_openings(text).filter_map(|(start, end, kind)| {
        let counts = body_follows(&text[end..])
            || (ends_its_line(text, end)
                && (begins_its_line(text, start) || a_body_s_line_follows(text, end)));
        counts.then_some((start, kind))
    })
}

/// Every armour written on one line of `text` (the module's fourth place),
/// each as where its first opening starts and its kind, in order: a line
/// that ends, white space aside, with a private key's label and its dashes,
/// whose first opening begins it or stands before the closing that ends
/// it. A line is read once: linear in the text.
fn one_line_armours(text: &[u8]) -> impl Iterator<Item = (usize, Kind)> + '_ {
    let mut start = 0;
    memchr::memchr_iter(b'\n', text)
        .chain(std::iter::once(text.len()))
        .filter_map(move |end| {
            let line_start = start;
            start = end + 1;
            let line = text.get(line_start..end)?;
            one_line_armour(line).map(|(at, kind)| (line_start + at, kind))
        })
}

/// Where the armour written on `line` starts, and its kind: that of its
/// first opening's label where it is a key's, else of the label that ends
/// the line, else a PEM key's; `None` where `line` is none (see
/// [`one_line_armours`]).
fn one_line_armour(line: &[u8]) -> Option<(usize, Kind)> {
    let line = &line[..=line.iter().rposition(|byte| !is_space(*byte))?];
    if !line.ends_with(PRIVATE_KEY_ENDS) && !line.ends_with(OPENPGP_ENDS) {
        return None;
    }
    let opening = memmem::find(line, ARMOUR_BEGINS)?;
    let label = &line[opening + ARMOUR_BEGINS.len()..];
    let first = memmem::find(label, DASHES).and_then(|end| Kind::of_label(&label[..end]));
    // The label that ends the line: after the last dashes before its own.
    let tail = &line[..line.len() - DASHES.len()];
    let marker = memmem::rfind(tail, DASHES)?;
    let rest = &tail[marker + DASHES.len()..];
    let closing = rest.strip_prefix(b"END ");
    let last = closing
        .or_else(|| rest.strip_prefix(b"BEGIN "))
        .and_then(Kind::of_label);
    let closes = closing.is_some() && last.is_some() && marker > opening;
    let before = &line[..opening];
    let before = before.strip_prefix(BYTE_ORDER_MARK).unwrap_or(before);
    let begins = before.iter().all(|byte| is_space(*byte));
    (begins || closes).then_some((opening, first.or(last).unwrap_or(Kind::OtherPem)))
}

/// Whether an armour's body begins `rest`, the text after an opening, as
/// the scan finds one: after white space, line feeds and a line feed's
/// escapes, and the armour's headers, each to its line's end, [`BODY`]
/// characters of Base64 -- or, where a header's value runs on to the end
/// of the line, a key flattened onto one line with its headers, the body
/// after white space within it. A header that holds an opening ends the
/// look: that opening is judged for itself.
fn body_follows(rest: &[u8]) -> bool {
    let mut at = 0;
    loop {
        at += skipped_separators(&rest[at..]);
        if begins_a_body(&rest[at..]) {
            return true;
        }
        let Some((value, end)) = header(&rest[at..]) else {
            return false;
        };
        if value
            .iter()
            .enumerate()
            .any(|(space, byte)| is_space(*byte) && begins_a_body(&value[space + 1..]))
        {
            return true;
        }
        at += end;
    }
}

/// Whether `text` begins with [`BODY`] characters of Base64.
fn begins_a_body(text: &[u8]) -> bool {
    text.get(..BODY)
        .is_some_and(|body| body.iter().all(|byte| is_base64(*byte)))
}

/// How many bytes of white space, line feeds and a line feed's escapes
/// (`\n`, `\r`, their backslash escaped again in a string a string holds)
/// `text` begins with.
fn skipped_separators(text: &[u8]) -> usize {
    let mut at = 0;
    loop {
        match text[at..] {
            [byte, ..] if is_space(byte) => at += 1,
            [b'\\', ..] => {
                let backslashes = text[at..].iter().take_while(|byte| **byte == b'\\').count();
                match text.get(at + backslashes) {
                    Some(b'n' | b'r') => at += backslashes + 1,
                    _ => return at,
                }
            }
            _ => return at,
        }
    }
}

/// The value of the armour's header `text` begins with -- a name of ASCII
/// letters and hyphens, `: `, its value to its line's end or a line feed's
/// escape, whichever comes first -- and where it ends; `None` where `text`
/// begins with no header, or with one an opening comes in before its end.
/// The look ends at the first of the three.
fn header(text: &[u8]) -> Option<(&[u8], usize)> {
    let name = match text.first() {
        Some(byte) if byte.is_ascii_alphabetic() => text
            .iter()
            .take_while(|byte| byte.is_ascii_alphabetic() || **byte == b'-')
            .count(),
        _ => return None,
    };
    let start = name + b": ".len();
    let value = text[name..].strip_prefix(b": ")?;
    for at in memchr::memchr3_iter(b'\n', b'\\', b'-', value) {
        match value[at..] {
            [b'\n', ..] => return Some((&value[..at], start + at + 1)),
            [b'\\', b'n', ..] => return Some((&value[..at], start + at + 2)),
            _ if value[at..].starts_with(ARMOUR_BEGINS) => return None,
            _ => {}
        }
    }
    Some((value, text.len()))
}

/// Whether, after the line that ends at `at` in `text`, the next line that
/// is not blank is a body's -- Base64 alone, or an armour's header -- or no
/// line follows. The look ends at that line's end.
fn a_body_s_line_follows(text: &[u8], at: usize) -> bool {
    let mut rest = &text[at..];
    loop {
        let Some(end) = rest.iter().position(|byte| is_line_end(*byte)) else {
            return true;
        };
        rest = &rest[end + 1..];
        let line = &rest[..rest
            .iter()
            .position(|byte| is_line_end(*byte))
            .unwrap_or(rest.len())];
        let content = line.trim_ascii();
        if content.iter().all(|byte| is_space(*byte)) {
            if line.len() == rest.len() {
                return true;
            }
            continue;
        }
        return content.iter().all(|byte| is_base64(*byte)) || header(content).is_some();
    }
}

/// Every age identity in `text`, each as where it starts, in order: its
/// prefix and [`AGE_BODY`] characters of the body's after it.
pub(crate) fn age_identities(text: &[u8]) -> impl Iterator<Item = usize> + '_ {
    memmem::find_iter(text, AGE_PREFIX.as_bytes()).filter(|start| {
        text[start + AGE_PREFIX.len()..]
            .get(..AGE_BODY)
            .is_some_and(|body| body.iter().all(|byte| is_age_character(*byte)))
    })
}

/// Whether `byte` is a character of an age identity's body as the scan
/// finds one: a digit or an upper-case letter. The same set as the scan's
/// character class of it, `AGE_CHARACTERS`.
pub(crate) fn is_age_character(byte: u8) -> bool {
    byte.is_ascii_digit() || byte.is_ascii_uppercase()
}

/// Every first line of `PuTTY`'s key file in `text` that begins its line,
/// white space aside, each as where its prefix starts, in order: the
/// prefix, a version of one digit or more, `: ` and the key's algorithm.
pub(crate) fn putty_headers(text: &[u8]) -> impl Iterator<Item = usize> + '_ {
    putty_forms(text).filter(|start| begins_its_line(text, *start))
}

/// Every first line of `PuTTY`'s key file in `text`, wherever it stands,
/// each as where its prefix starts, in order: the prefix, a version of one
/// digit or more, `: ` and the key's algorithm.
fn putty_forms(text: &[u8]) -> impl Iterator<Item = usize> + '_ {
    memmem::find_iter(text, PUTTY_BEGINS).filter(|start| {
        let rest = &text[start + PUTTY_BEGINS.len()..];
        let digits = rest.iter().take_while(|byte| byte.is_ascii_digit()).count();
        digits > 0
            && rest[digits..]
                .strip_prefix(PUTTY_SEPARATOR)
                .and_then(<[u8]>::first)
                .is_some_and(|byte| !is_space(*byte) && !is_line_end(*byte))
    })
}

/// Whether only white space stands between `at` and the start of its line
/// in `text`: a line end, or the text's start, a byte order mark there
/// aside.
fn begins_its_line(text: &[u8], at: usize) -> bool {
    let before = &text[..at];
    let before = before.strip_prefix(BYTE_ORDER_MARK).unwrap_or(before);
    before
        .iter()
        .rev()
        .find(|byte| !is_space_within_a_line(**byte))
        .is_none_or(|byte| is_line_end(*byte))
}

/// Whether only white space stands between `at` and the end of its line in
/// `text`.
fn ends_its_line(text: &[u8], at: usize) -> bool {
    text[at..]
        .iter()
        .find(|byte| !is_space_within_a_line(**byte))
        .is_none_or(|byte| is_line_end(*byte))
}

/// Whether `byte` ends a line: a line feed, or a NUL, as a binary's strings
/// end.
fn is_line_end(byte: u8) -> bool {
    byte == b'\n' || byte == 0
}

/// Whether `byte` is white space, ASCII's as Python's `str.isspace` and the
/// scan count it: the tab to the carriage return, the information
/// separators and the space.
fn is_space(byte: u8) -> bool {
    matches!(byte, b'\t'..=b'\r' | 0x1C..=b' ')
}

/// Whether `byte` is white space that does not end a line.
fn is_space_within_a_line(byte: u8) -> bool {
    is_space(byte) && !is_line_end(byte)
}

/// Whether `byte` is a character of Base64 (RFC 4648 §4), its padding
/// among them.
fn is_base64(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=')
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{AGE_BODY, AGE_PREFIX, Kind, private_key, private_key_in_file};

    /// The first line of an armour labelled `label`, made of parts, so
    /// that this file holds no key's.
    fn opening(label: &str) -> String {
        ["-----BEG", "IN ", label, "-----"].concat()
    }

    /// The last line of an armour labelled `label`.
    fn closing(label: &str) -> String {
        ["-----E", "ND ", label, "-----"].concat()
    }

    /// An armour labelled `label` as a key's file holds it: its opening
    /// line, a body of lines of 64 characters, its closing line.
    fn armour(label: &str) -> String {
        let line = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj";
        format!("{}\n{line}\n{line}\n{}\n", opening(label), closing(label))
    }

    /// An age identity of the shape `age-keygen` writes, its body of
    /// Bech32's characters, made of parts.
    fn age_identity() -> String {
        let body = "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L".repeat(2);
        [AGE_PREFIX, &body[..AGE_BODY]].concat()
    }

    /// `PuTTY`'s key file of the version `version`, as `puttygen` writes one
    /// of an Ed25519 key, its first line made of parts.
    fn putty_file(version: &str) -> String {
        format!(
            "{}{version}: ssh-ed25519\r\nEncryption: none\r\nComment: a test's\r\n\
             Public-Lines: 2\r\nAAAAC3NzaC1lZDI1NTE5AAAAIOs\r\nAAAA\r\n\
             Private-Lines: 1\r\nAAAAIGv\r\nPrivate-MAC: 00\r\n",
            ["PuTTY-User", "-Key-File-"].concat()
        )
    }

    /// Verifies: REQ-SEC-256. Technique: equivalence classes, one of each kind
    /// a key's file is written in. Oracle: the kinds' standards -- RFC 7468
    /// §10 and §11, OpenSSL's traditional labels, OpenSSH's
    /// `PROTOCOL.key`, RFC 9580 §6.2, age's format, `PuTTY`'s `sshpubk.c`.
    #[test]
    fn every_kind_of_key_s_file_is_known_as_its_kind() {
        for (label, kind) in [
            ("PRIVATE KEY", Kind::Pkcs8),
            ("ENCRYPTED PRIVATE KEY", Kind::EncryptedPkcs8),
            ("RSA PRIVATE KEY", Kind::Rsa),
            ("EC PRIVATE KEY", Kind::Ec),
            ("DSA PRIVATE KEY", Kind::Dsa),
            ("OPENSSH PRIVATE KEY", Kind::OpenSsh),
            ("ANY PRIVATE KEY", Kind::OtherPem),
            ("PGP PRIVATE KEY", Kind::OtherPem),
            ("PGP PRIVATE KEY BLOCK", Kind::OpenPgp),
        ] {
            assert_eq!(private_key(armour(label).as_bytes()), Some(kind), "{label}");
        }
        let age = format!(
            "# created: 2026-12-29T02:52:28+01:00\n# public key: age1\n{}\n",
            age_identity()
        );
        assert_eq!(private_key(age.as_bytes()), Some(Kind::Age));
        for version in ["1", "2", "3", "10"] {
            assert_eq!(
                private_key(putty_file(version).as_bytes()),
                Some(Kind::Putty),
                "{version}"
            );
        }
    }

    /// Verifies: REQ-SEC-256. Technique: equivalence classes of what is no
    /// key -- another armour, a public key's line, the words mentioned, a
    /// form cut short. Oracle: the kinds' standards: none of these is a
    /// private key's form.
    #[test]
    fn what_only_resembles_a_key_is_none() {
        for label in [
            "CERTIFICATE",
            "PUBLIC KEY",
            "RSA PUBLIC KEY",
            "PGP PUBLIC KEY BLOCK",
            "PGP SIGNATURE",
            "PRIVATE KEY BLOCK",
            "RSA PRIVATE KEY BLOCK",
            "",
        ] {
            assert_eq!(private_key(armour(label).as_bytes()), None, "{label:?}");
        }
        let short_body = [AGE_PREFIX, &"Q".repeat(AGE_BODY - 1)].concat();
        let lower_case = age_identity().to_lowercase();
        let other_character = [AGE_PREFIX, &"q".repeat(AGE_BODY)].concat();
        let putty = ["PuTTY-User", "-Key-File-"].concat();
        for text in [
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 somebody@gw\n".to_owned(),
            format!(
                "grep -q -- '{}' \"$1\" && echo found\n",
                opening("PRIVATE KEY")
            ),
            format!("const BEGIN: &str = \"{}\\n\";", opening("RSA PRIVATE KEY")),
            format!("expected {} in its place\n", opening("PRIVATE KEY")),
            "A private key is written with -----BEGIN and a footer.\n".to_owned(),
            ["-----BEGIN ", "PRIVATE KEY\nAAAA\n"].concat(),
            ["-----BEGIN ", "PRIVATE KEY----\nAAAA\n"].concat(),
            ["PRIVATE KEY", "-----\n"].concat(),
            short_body,
            lower_case,
            other_character,
            format!("{putty}: ssh-ed25519\n"),
            format!("{putty}3:ssh-ed25519\n"),
            format!("{putty}3: \n"),
            format!("{putty}3: "),
            format!("x {putty}3: ssh-ed25519\n"),
            format!("{putty}x: ssh-ed25519\n"),
            String::new(),
        ] {
            assert_eq!(private_key(text.as_bytes()), None, "{text:?}");
        }
    }

    /// Verifies: REQ-SEC-256. Technique: equivalence classes of the three
    /// places an armour's opening counts and of those it does not, and
    /// boundary values of the white space around it and of a body's length.
    /// Oracle: the module's specification -- alone on its line, its body
    /// after it, or the end of a line a body's line follows.
    #[test]
    fn an_opening_counts_alone_on_its_line_before_its_body_or_ending_a_line_before_one() {
        let key = opening("PRIVATE KEY");
        let line = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj";
        for text in [
            // Alone on its line.
            format!("{key}\n"),
            key.clone(),
            format!("\u{FEFF}  \t{key}\r\n"),
            format!("before\n\x0C\x0B{key}  \x1F\nafter"),
            format!("\0\0\0{key}\0MIIE"),
            format!(
                "{}\nAAAA\n{}\n{key}\nBBBB\n",
                opening("CERTIFICATE"),
                closing("CERTIFICATE")
            ),
            // Its body after it: on its line, in a JSON string, after its
            // headers, in a string a JSON string holds, flattened onto one
            // line with its headers, in lines a carriage return ends, after a
            // public key's comment.
            format!("{key} {line} {}", closing("PRIVATE KEY")),
            format!("{{\"private_key\": \"{key}\\n{line}\\n\"}}"),
            format!("x {key}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\n{line}\n"),
            format!("\"{key}\\nProc-Type: 4,ENCRYPTED\\nDEK-Info: AES-128-CBC,00\\n\\n{line}\""),
            format!("\"{key}\\\\n{line}\\\\n\""),
            format!("x {key} Proc-Type: 4,ENCRYPTED DEK-Info: AES-128-CBC,00 {line} {line}"),
            format!("x {key}\rProc-Type: 4,ENCRYPTED\rDEK-Info: AES-128-CBC,00\r\r{line}\r"),
            format!("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 admin@host {key} {line}"),
            format!("\x1C{key}{}", &line[..40]),
            // The end of a line a body's line, or nothing, follows.
            format!("the key: {key}\n\n  MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n"),
            format!("the key: {key}\r\nProc-Type: 4,ENCRYPTED\r\n"),
            format!("the key: {key}"),
            format!("the key: {key}\n \n"),
            // An armour on one line, whatever its body: beginning it, or
            // before the closing that ends it.
            format!("{key} abc {}", closing("PRIVATE KEY")),
            format!("{key} abc -----BEGIN X PRIVATE KEY-----"),
            format!("x={key} abc {}\r", closing("PRIVATE KEY")),
            format!("x={key} abc {}", closing("RSA PRIVATE KEY")),
        ] {
            assert_eq!(private_key(text.as_bytes()), Some(Kind::Pkcs8), "{text:?}");
        }
        for text in [
            format!("x{key}x\n"),
            format!("'{key}'"),
            format!("const BEGIN: &str = \"{key}\\n\";"),
            format!("{key} marks where a key begins\n"),
            format!("The header reads {key}\nfollowed by its body.\n"),
            format!("{key} {}", &line[..39]),
            format!("x {key}\nProc-Type: {} x\n", opening("PRIVATE KEY")),
            format!("x {key}\nNo-Value:\n"),
            format!("x {key} Note: an armour opens so, its body after it\n"),
            format!("x {key}\\\\t{line}"),
            format!("x {key} abc {}", closing("CERTIFICATE")),
            format!("x {key} and its words PRIVATE KEY-----"),
            format!("x {key} abc {} x", closing("PRIVATE KEY")),
        ] {
            assert_eq!(private_key(text.as_bytes()), None, "{text:?}");
        }
        // An age identity is a key wherever it stands.
        for text in [
            format!("SOPS_AGE_KEY=\"{}\"", age_identity()),
            format!("x{}y", age_identity()),
        ] {
            assert_eq!(private_key(text.as_bytes()), Some(Kind::Age), "{text:?}");
        }
        // `PuTTY`'s first line, after white space, a line end or a byte order
        // mark alone.
        let putty = putty_file("3");
        for text in [
            format!(" \t{putty}"),
            format!("before\r\n{putty}"),
            format!("\u{FEFF}{putty}"),
            format!("\0{putty}"),
        ] {
            assert_eq!(private_key(text.as_bytes()), Some(Kind::Putty), "{text:?}");
        }
    }

    /// Verifies: REQ-SEC-256. Technique: equivalence classes of a file's
    /// beginning (text, a NUL in its first 256 bytes) and boundary values of
    /// where a key and a NUL stand. Oracle: the module's specification -- a
    /// text read whole, a binary by its beginning alone.
    #[test]
    fn a_file_is_judged_whole_as_text_and_by_its_beginning_as_a_binary() {
        let key = format!("{}\nAAAA\n", opening("PRIVATE KEY"));
        let padded = |byte: u8, length: usize| {
            let mut contents = vec![byte; length];
            contents.extend_from_slice(key.as_bytes());
            contents
        };
        assert_eq!(super::BEGINNING, 256);
        assert_eq!(private_key_in_file(&padded(b'\n', 4096)), Some(Kind::Pkcs8));
        let mut library = padded(0, 4096);
        assert_eq!(
            private_key_in_file(&library),
            None,
            "past a binary's beginning"
        );
        library.truncate(100);
        library.extend_from_slice(key.as_bytes());
        assert_eq!(
            private_key_in_file(&library),
            Some(Kind::Pkcs8),
            "in its beginning"
        );
        let mut late = padded(b'\n', 256);
        late.push(0);
        assert_eq!(
            private_key_in_file(&late),
            Some(Kind::Pkcs8),
            "a NUL past 256 bytes"
        );
        for (at, judged) in [(255, None), (256, Some(Kind::Pkcs8))] {
            let mut contents = vec![b'\n'; 300];
            contents[at] = 0;
            contents.extend_from_slice(key.as_bytes());
            assert_eq!(private_key_in_file(&contents), judged, "a NUL at {at}");
        }
        assert_eq!(private_key_in_file(b""), None);
        // In a binary's beginning, a key's armour line's words wherever
        // they stand: of the first key's opening's kind, else a PEM key's.
        for (words, kind) in [
            (
                format!("KEY={}\x1eSSL_CTX", opening("RSA PRIVATE KEY")),
                Kind::Rsa,
            ),
            (
                format!("x{}x", opening("PGP PRIVATE KEY BLOCK")),
                Kind::OpenPgp,
            ),
            (format!("x{}x", closing("EC PRIVATE KEY")), Kind::OtherPem),
        ] {
            let mut binary = b"\x7FELF\0".to_vec();
            binary.extend_from_slice(words.as_bytes());
            assert_eq!(private_key_in_file(&binary), Some(kind), "{words:?}");
            assert_eq!(private_key(&binary), None, "{words:?} in a text");
        }
        let certificate = format!("\0x{}x", opening("CERTIFICATE"));
        assert_eq!(private_key_in_file(certificate.as_bytes()), None);
    }

    /// Verifies: REQ-SEC-256. Technique: equivalence classes of where an
    /// opening stands in a message (alone, quoted, coloured, after words),
    /// of its label (a key's, a certificate's) and of the form (an armour,
    /// `PuTTY`'s file, an age identity). Oracle: the module's specification
    /// of [`armour_opened`] and [`armour_closed`] -- every opening of a key's
    /// label and `PuTTY`'s first line open an armour wherever they stand, an
    /// age identity none; a closing or `PuTTY`'s MAC closes one.
    #[test]
    fn an_armour_is_opened_by_a_key_s_opening_wherever_it_stands() {
        use super::{armour_closed, armour_opened};
        let key = opening("RSA PRIVATE KEY");
        for text in [
            key.clone(),
            format!("'{key}'"),
            format!("\x1b[1m{key}\x1b[0m"),
            format!("expected {key} in its place"),
        ] {
            assert_eq!(armour_opened(text.as_bytes()), Some(Kind::Rsa), "{text:?}");
        }
        let putty = format!("the file: {}", putty_file("3"));
        assert_eq!(armour_opened(putty.as_bytes()), Some(Kind::Putty));
        for text in [opening("CERTIFICATE"), age_identity(), "nothing".to_owned()] {
            assert_eq!(armour_opened(text.as_bytes()), None, "{text:?}");
        }
        assert!(armour_closed(closing("RSA PRIVATE KEY").as_bytes()));
        assert!(armour_closed(b"Private-MAC: 0a1b"));
        assert!(!armour_closed(key.as_bytes()));
    }

    /// Verifies: REQ-SEC-256. Technique: boundary values of a text's shape
    /// -- openings by the ten thousand on one line, each followed by what
    /// begins a header, or each ending its line. Oracle: the module's
    /// specification -- each look around an opening ends at the next one, so
    /// a text of megabytes is judged in one pass, and holds no key; a look
    /// that ran to the text's end from each would take minutes.
    #[test]
    fn openings_by_the_ten_thousand_are_judged_in_one_pass() {
        let key = opening("PRIVATE KEY");
        for unit in [
            format!("{key}A: "),
            format!("x {key}\n"),
            format!("{key}A-"),
        ] {
            let text = unit.repeat(50_000) + ".";
            assert_eq!(private_key(text.as_bytes()), None, "{unit:?}");
        }
    }

    /// Verifies: REQ-SEC-256. Technique: equivalence classes of the order
    /// keys of different kinds stand in, and of a label that runs past its
    /// line. Oracle: the module's specification -- the kind of the first
    /// key in the text.
    #[test]
    fn the_first_key_in_a_text_names_its_kind() {
        let pgp = armour("PGP PRIVATE KEY BLOCK");
        let age = age_identity();
        let putty = putty_file("2");
        assert_eq!(
            private_key(format!("{pgp}{age}\n{putty}").as_bytes()),
            Some(Kind::OpenPgp)
        );
        assert_eq!(
            private_key(format!("{age}\n{pgp}{putty}").as_bytes()),
            Some(Kind::Age)
        );
        assert_eq!(
            private_key(format!("{putty}{age}\n{pgp}").as_bytes()),
            Some(Kind::Putty)
        );
        // An opening that no key's label closes on its line, before one
        // that does: the second is found, its label read up to its own
        // dashes.
        let unclosed = ["-----BEGIN ", "PRIVATE KEY\n"].concat();
        assert_eq!(
            private_key(format!("{unclosed}{}", armour("EC PRIVATE KEY")).as_bytes()),
            Some(Kind::Ec)
        );
        // A key after an opening of no key's on the same line.
        let both = format!(
            "{} {}\n",
            opening("CERTIFICATE"),
            opening("DSA PRIVATE KEY")
        );
        assert_eq!(private_key(both.as_bytes()), Some(Kind::Dsa));
    }

    /// Verifies: REQ-SEC-256. Technique: equivalence classes of the kinds.
    /// Oracle: the kinds' standards, and the words each kind is said in.
    #[test]
    fn each_kind_says_what_it_is() {
        let kinds = [
            (Kind::Pkcs8, "a PKCS #8 private key"),
            (Kind::EncryptedPkcs8, "an encrypted PKCS #8 private key"),
            (Kind::Rsa, "an RSA private key (PKCS #1)"),
            (Kind::Ec, "an elliptic-curve private key (SEC 1)"),
            (Kind::Dsa, "a DSA private key"),
            (Kind::OpenSsh, "an OpenSSH private key"),
            (Kind::OtherPem, "a PEM private key"),
            (Kind::OpenPgp, "an OpenPGP secret key"),
            (Kind::Age, "an age identity"),
            (Kind::Putty, "a PuTTY private key"),
        ];
        for (kind, said) in kinds {
            assert_eq!(kind.to_string(), said);
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_key_s_line_among_any_lines_is_found_and_a_mention_is_not(
            before in "[ -~\n]{0,120}",
            after in "[ -~\n]{0,120}",
            label in "(|ENCRYPTED |RSA |EC |DSA |OPENSSH |[A-Z0-9]{1,8} )PRIVATE KEY",
        ) {
            // Metamorphic, oracle: the module's specification -- a text
            // that holds no key holds one once a key's opening line is set
            // between its lines, and none when the opening stands inside a
            // line, words on both sides of it.
            prop_assume!(private_key(before.as_bytes()).is_none());
            prop_assume!(private_key(after.as_bytes()).is_none());
            let opened = format!("{before}\n{}\n{after}", opening(&label));
            prop_assert!(private_key(opened.as_bytes()).is_some(), "{opened:?}");
            let joined = format!("{before}\n{after}");
            prop_assume!(private_key(joined.as_bytes()).is_none());
            let mentioned = format!("{before}\nx {} x\n{after}", opening(&label));
            prop_assert!(private_key(mentioned.as_bytes()).is_none(), "{mentioned:?}");
        }

        #[test]
        fn any_bytes_are_judged_and_a_kind_found_is_one_of_their_forms(
            before in proptest::collection::vec(any::<u8>(), 0..200),
            form in 0..4_usize,
            after in proptest::collection::vec(any::<u8>(), 0..200),
        ) {
            // Property, oracle: the invariant that every input is judged,
            // a file as the text it holds or by its beginning, and that a
            // kind found stands in it by its form's first bytes -- one of
            // the forms set among any bytes, or none.
            let forms =
                [String::new(), opening("RSA PRIVATE KEY"), age_identity(), putty_file("3")];
            let line_feed = "\n".as_bytes();
            let form = forms[form].as_bytes();
            let bytes = [before.as_slice(), line_feed, form, line_feed, after.as_slice()].concat();
            let beginning = &bytes[..bytes.len().min(super::BEGINNING)];
            let judged = private_key_in_file(&bytes);
            if beginning.contains(&0) {
                // A key the beginning holds as a text, else the words
                // a key's armour line ends with, wherever they stand.
                let named = |words: &[u8]| beginning.windows(words.len()).any(|at| at == words);
                let words = named(b"PRIVATE KEY-----") || named(b"PGP PRIVATE KEY BLOCK-----");
                let text = private_key(beginning);
                prop_assert!(text.is_none_or(|kind| judged == Some(kind)), "{bytes:?}");
                prop_assert_eq!(judged.is_some(), text.is_some() || words, "{:?}", bytes);
            } else {
                prop_assert_eq!(judged, private_key(&bytes));
            }
            let needle = |kind: Kind| -> &'static [u8] {
                match kind {
                    Kind::Age => AGE_PREFIX.as_bytes(),
                    Kind::Putty => b"PuTTY-User-Key-File-",
                    _ => b"-----BEGIN ",
                }
            };
            let found = private_key(&bytes).map(needle);
            let stands_in =
                |first: &[u8]| bytes.windows(first.len()).any(|window| window == first);
            prop_assert!(found.is_none_or(stands_in), "{found:?} in {bytes:?}");
        }
    }
}
