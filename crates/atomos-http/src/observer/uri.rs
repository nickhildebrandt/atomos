// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A request target as the server it is sent to reads it: its path and
//! query percent-decoded, the dot segments of its path resolved (RFC 3986
//! section 5.2.4), and what a server's [`Personality`] does beside --
//! slashes merged, a backslash taken for a slash, `%u` decoded, the path's
//! case folded. Every encoding two readers read apart is said.

use super::{Ambiguity, Personality};

/// What a request target is read as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Read {
    /// Its path and query, normalized as the personality's server reads
    /// them.
    pub(super) normalized: Vec<u8>,
    /// The host an absolute target names, without its port, lower-case.
    pub(super) host: Option<Vec<u8>>,
}

/// The host the authority `bytes` names, as a server cuts it from whatever
/// came (RFC 3986 section 3.2): after the last `@`, an IP literal with its
/// brackets up to its `]` -- the rest whole where it does not close -- or
/// what stands before the last colon. What it names is read strictly, and
/// refused, by atomos-uri's one reader of an authority alone
/// (`crate::authority`); an observer reads what came, refused or not.
pub(super) fn authority_host(bytes: &[u8]) -> &[u8] {
    let rest = match bytes.iter().rposition(|&byte| byte == b'@') {
        Some(at) => &bytes[at + 1..],
        None => bytes,
    };
    if rest.first() == Some(&b'[') {
        return match rest.iter().position(|&byte| byte == b']') {
            Some(close) => &rest[..=close],
            None => rest,
        };
    }
    match rest.iter().rposition(|&byte| byte == b':') {
        Some(colon) => &rest[..colon],
        None => rest,
    }
}

/// The scheme and authority an absolute-form target begins with (RFC 9112
/// section 3.2.2), of any scheme, and where its path begins; none where it
/// is of another form.
pub(super) fn absolute(target: &[u8]) -> Option<(&[u8], &[u8], usize)> {
    let colon = target.iter().position(|&byte| byte == b':')?;
    let scheme = &target[..colon];
    let schemed = !scheme.is_empty()
        && scheme
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"+-.".contains(byte));
    if !schemed || !target[colon..].starts_with(b"://") {
        return None;
    }
    let rest = &target[colon + 3..];
    let end = rest
        .iter()
        .position(|&byte| matches!(byte, b'/' | b'?' | b'#'))
        .unwrap_or(rest.len());
    Some((scheme, &rest[..end], colon + 3 + end))
}

/// The value of a hexadecimal digit.
fn hexadecimal(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// `bytes` percent-decoded as `personality`'s server decodes them; an
/// invalid escape kept as it came; what two readers read apart said into
/// `ambiguities`.
fn decoded(bytes: &[u8], personality: Personality, ambiguities: &mut Vec<Ambiguity>) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        if byte != b'%' {
            out.push(byte);
            at += 1;
            continue;
        }
        let pair = bytes
            .get(at + 1)
            .and_then(|&high| hexadecimal(high))
            .zip(bytes.get(at + 2).and_then(|&low| hexadecimal(low)));
        if let Some((high, low)) = pair {
            let value = high << 4 | low;
            if value == 0 {
                ambiguities.push(Ambiguity::PercentNul);
            }
            if value == b'/' || value == b'\\' {
                ambiguities.push(Ambiguity::PercentSeparator);
            }
            out.push(value);
            at += 3;
            continue;
        }
        // `%uXXXX`, the encoding of IIS: decoded by it alone, to the byte
        // of a code point below 256, else to `?` as IIS's best fit does
        // for one it cannot fit.
        let wide = bytes.get(at + 1).is_some_and(|&u| u == b'u' || u == b'U')
            && bytes
                .get(at + 2..at + 6)
                .is_some_and(|digits| digits.iter().all(|&digit| hexadecimal(digit).is_some()));
        if wide {
            ambiguities.push(Ambiguity::PercentU);
            if personality == Personality::Iis {
                let point = bytes[at + 2..at + 6].iter().fold(0_u32, |point, &digit| {
                    point << 4 | u32::from(hexadecimal(digit).unwrap_or(0))
                });
                out.push(u8::try_from(point).unwrap_or(b'?'));
                at += 6;
                continue;
            }
        } else {
            ambiguities.push(Ambiguity::PercentInvalid);
        }
        out.push(byte);
        at += 1;
    }
    out
}

/// `path` with its dot segments resolved (RFC 3986 section 5.2.4), and,
/// where `merge`, every run of slashes made one.
fn resolved(path: &[u8], merge: bool) -> Vec<u8> {
    let mut segments: Vec<&[u8]> = Vec::new();
    let absolute = path.first() == Some(&b'/');
    let pieces: Vec<&[u8]> = path.split(|&byte| byte == b'/').collect();
    let last = pieces.len() - 1;
    let mut directory = false;
    for (at, piece) in pieces.iter().enumerate() {
        directory = false;
        match *piece {
            b"." => directory = true,
            b".." => {
                segments.pop();
                directory = true;
            }
            b"" if merge && at != last => {}
            b"" if at == 0 && absolute => {}
            _ => segments.push(piece),
        }
    }
    let mut out = Vec::with_capacity(path.len());
    if absolute {
        out.push(b'/');
    }
    out.extend_from_slice(&segments.join(&b'/'));
    if directory && !segments.is_empty() {
        out.push(b'/');
    }
    out
}

/// What `target` is read as by `personality`'s server; what two readers
/// read apart said into `ambiguities`.
pub(super) fn read(
    target: &[u8],
    personality: Personality,
    ambiguities: &mut Vec<Ambiguity>,
) -> Read {
    let mut rest = target;
    let mut host = None;
    // The absolute form (RFC 9112 section 3.2.2), cut as a server cuts it:
    // its authority names the host, and the path after it is what is
    // normalized.
    if let Some((_, authority, path)) = absolute(rest) {
        host = Some(super::host(authority));
        rest = &rest[path..];
    }
    if let Some(fragment) = rest.iter().position(|&byte| byte == b'#') {
        ambiguities.push(Ambiguity::TargetFragment);
        rest = &rest[..fragment];
    }
    let (path, query) = match rest.iter().position(|&byte| byte == b'?') {
        Some(at) => (&rest[..at], Some(&rest[at..])),
        None => (rest, None),
    };
    let mut path = decoded(path, personality, ambiguities);
    if path.contains(&b'\\') {
        ambiguities.push(Ambiguity::Backslash);
        if personality == Personality::Iis {
            for byte in &mut path {
                if *byte == b'\\' {
                    *byte = b'/';
                }
            }
        }
    }
    let merge = personality != Personality::Rfc;
    let mut normalized = resolved(&path, merge);
    if personality == Personality::Iis {
        normalized.make_ascii_lowercase();
    }
    if let Some(query) = query {
        normalized.extend_from_slice(&decoded(query, personality, ambiguities));
    }
    Read { normalized, host }
}
