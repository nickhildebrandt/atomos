// SPDX-License-Identifier: Apache-2.0

//! The words every lab's tables hold (decision 0254 section 8; the picture
//! lab of roadmap M22.685) -- a name, a URL, a file's origin, a relative
//! path, a size -- each judged one way for every lab, so that a word one
//! lab reads is never read otherwise by another.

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

/// Whether `url` is an HTTPS URL with a host.
#[must_use]
pub fn is_https(url: &str) -> bool {
    url.strip_prefix("https://").is_some_and(|rest| {
        !rest.is_empty() && !rest.starts_with('/') && rest.bytes().all(|b| b.is_ascii_graphic())
    })
}

/// Whether `url` may be a file's origin: an HTTPS URL, or a plain-HTTP one
/// -- what pdf.js's links and some publishers of pictures name -- since the
/// file is held to its digest, not to the way it came.
#[must_use]
pub fn is_origin(url: &str) -> bool {
    is_https(url)
        || url
            .strip_prefix("http://")
            .is_some_and(|rest| is_https(&format!("https://{rest}")))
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
