// SPDX-License-Identifier: Apache-2.0

//! The words every lab's tables hold (decision 0254 section 8; the picture
//! lab of roadmap M22.685) -- a name, a URL, a file's origin, a relative
//! path, a size -- each judged one way for every lab, so that a word one
//! lab reads is never read otherwise by another.

use atomos_uri::Reference;

/// Whether `word` is a name: lower-case letters, digits, hyphens and full
/// stops, beginning with a letter or a digit, as an SPDX identifier is
/// written lower-case.
#[must_use]
pub fn is_name(word: &str) -> bool {
    word.bytes()
        .next()
        .is_some_and(|first| first.is_ascii_lowercase() || first.is_ascii_digit())
        && word
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
}

/// The scheme of `url`, in lower case, where it reads as a URI of a host
/// by the one reader of URI references (RFC 3986).
fn hosted_scheme(url: &str) -> Option<String> {
    Reference::read(url)
        .ok()
        .filter(|read| {
            read.authority()
                .is_some_and(|authority| authority.host().is_some())
        })
        .and_then(|read| read.scheme().map(str::to_owned))
}

/// Whether `url` is an HTTPS URL with a host.
#[must_use]
pub fn is_https(url: &str) -> bool {
    hosted_scheme(url).as_deref() == Some("https")
}

/// Whether `url` may be a file's origin: an HTTPS URL, or a plain-HTTP one
/// -- what pdf.js's links and some publishers of pictures name -- since the
/// file is held to its digest, not to the way it came.
#[must_use]
pub fn is_origin(url: &str) -> bool {
    matches!(hosted_scheme(url).as_deref(), Some("https" | "http"))
}

/// Whether `path` is a plain relative path of two parts or more: no empty
/// part, no `.` or `..`, no backslash and no control character.
#[must_use]
pub fn is_plain_path(path: &str) -> bool {
    let parts: Vec<&str> = path.split('/').collect();
    parts.len() >= 2
        && parts
            .iter()
            .all(|part| !part.is_empty() && *part != "." && *part != "..")
        && !path.chars().any(|c| c == '\\' || c.is_control())
}

/// The size `written` says: a number of bytes above nought, in decimal
/// digits alone.
#[must_use]
pub fn byte_count(written: &str) -> Option<u64> {
    written
        .parse::<u64>()
        .ok()
        .filter(|size| *size > 0 && written.bytes().all(|b| b.is_ascii_digit()))
}
