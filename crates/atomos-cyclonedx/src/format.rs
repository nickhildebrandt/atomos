// SPDX-License-Identifier: Apache-2.0

//! The formats a CycloneDX schema's `format` keyword names, each held to
//! the standard JSON Schema draft 7 points it to (validation, section 7.3):
//!
//! - `date-time` and `date`: RFC 3339's `date-time` and `full-date`
//!   (section 5.6), a leap second only where it is 23:59:60 at UTC;
//! - `uri`: RFC 3986's `URI` (section 3), a scheme required, read by
//!   atomos's one reader of URI references (`atomos_uri::Reference`),
//!   which holds a host to what is reached: a name of labels, an IPv4
//!   address of four decimal numbers or an IPv6 address, a port up to
//!   65535. A host or a port that reader refuses and RFC 3986's grammar
//!   alone lets pass -- an `IPvFuture` literal, an escape or a
//!   sub-delimiter in a name, a name that ends in a number, a port past
//!   65535 -- is taken as text and not judged ([`Judged::Unjudged`]): a
//!   document of others names hosts nobody here asks, and only its form
//!   is checked (the coordinator, 2026-12-29);
//! - `iri-reference`: RFC 3987's `IRI-reference` (section 2.2), relative
//!   or absolute, its characters beyond ASCII where the RFC allows them,
//!   read here by its grammar: atomos-uri reads no IRI, and RFC 3987's
//!   mapping of one to a URI (section 3.1) leaves a name beyond ASCII
//!   escaped, which its host refuses, and cannot hold a private character
//!   to the query alone;
//! - `idn-email`: RFC 6531's `Mailbox` (section 3.3), RFC 5321's with
//!   UTF-8 in its local part and domain, the lengths RFC 5321 bounds
//!   (section 4.5.3.1).
//!
//! A format asserts: a string that does not hold to it is a violation, as
//! the checker atomos had before asked with its formats switched on. A
//! value that is not a string holds to every format.

use std::str::FromStr;

use jiff::civil::Date;

/// A format a schema names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Format {
    /// RFC 3339's `date-time`.
    DateTime,
    /// RFC 3339's `full-date`.
    Date,
    /// RFC 3986's `URI`.
    Uri,
    /// RFC 3987's `IRI-reference`.
    IriReference,
    /// RFC 6531's `Mailbox`.
    IdnEmail,
}

/// What a format says of a string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Judged {
    /// It holds to the format.
    Holds,
    /// It does not.
    Fails,
    /// It holds to the format's grammar, and its host or port is one
    /// atomos-uri's reader refuses: taken as text, not judged.
    Unjudged(atomos_uri::Error),
}

atomos_error::error! {
    /// A format no CycloneDX schema names.
    #[error("{0} is not a format this checker holds")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct Unknown(pub(crate) String);
}

impl FromStr for Format {
    type Err = Unknown;

    fn from_str(word: &str) -> Result<Self, Unknown> {
        Ok(match word {
            "date-time" => Self::DateTime,
            "date" => Self::Date,
            "uri" => Self::Uri,
            "iri-reference" => Self::IriReference,
            "idn-email" => Self::IdnEmail,
            _ => return Err(Unknown(word.to_owned())),
        })
    }
}

impl Format {
    /// The word a schema names it by.
    pub(crate) fn word(self) -> &'static str {
        match self {
            Self::DateTime => "date-time",
            Self::Date => "date",
            Self::Uri => "uri",
            Self::IriReference => "iri-reference",
            Self::IdnEmail => "idn-email",
        }
    }

    /// What the format says of `text`.
    pub(crate) fn judged(self, text: &str) -> Judged {
        let holds = match self {
            Self::DateTime => date_time(text),
            Self::Date => full_date(text.as_bytes()).is_some(),
            Self::Uri => return uri(text),
            Self::IriReference => iri_reference(text),
            Self::IdnEmail => mailbox(text),
        };
        if holds { Judged::Holds } else { Judged::Fails }
    }
}

/// RFC 3986's `URI`, read by atomos-uri; one whose host or port only that
/// reader refuses, unjudged.
fn uri(text: &str) -> Judged {
    match atomos_uri::Reference::read(text) {
        Ok(uri) if uri.scheme().is_some() => Judged::Holds,
        Err(error)
            if matches!(
                error.component(),
                atomos_uri::Component::Host | atomos_uri::Component::Port
            ) && text.is_ascii()
                && scheme_first(text)
                && iri_reference(text) =>
        {
            Judged::Unjudged(error)
        }
        _ => Judged::Fails,
    }
}

/// Whether `text` begins with a scheme and its `:` (RFC 3986 section 3.1).
fn scheme_first(text: &str) -> bool {
    let scheme = text.split_once(':').map_or("", |(scheme, _)| scheme);
    scheme
        .bytes()
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic())
        && scheme
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
}

/// The number the ASCII digits `digits` write; none where one is not a digit.
fn digits(digits: &[u8]) -> Option<u32> {
    digits.iter().try_fold(0u32, |number, &digit| {
        digit
            .is_ascii_digit()
            .then(|| number * 10 + u32::from(digit - b'0'))
    })
}

/// RFC 3339's `full-date`, `YYYY-MM-DD`: a day the one calendar has
/// (decision 0107), jiff's.
fn full_date(text: &[u8]) -> Option<Date> {
    let [y1, y2, y3, y4, b'-', m1, m2, b'-', d1, d2] = *text else {
        return None;
    };
    let (year, month, day) = (
        digits(&[y1, y2, y3, y4])?,
        digits(&[m1, m2])?,
        digits(&[d1, d2])?,
    );
    // Four digits are a year of jiff's, two a month's or a day's number.
    let (year, month, day) = (
        i16::try_from(year).ok()?,
        i8::try_from(month).ok()?,
        i8::try_from(day).ok()?,
    );
    Date::new(year, month, day).ok()
}

/// RFC 3339's `date-time`: `full-date "T" full-time`, `T` and `Z` in
/// either case (section 5.6's note), a leap second at 23:59:60 UTC alone.
fn date_time(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() < 20 || full_date(&bytes[..10]).is_none() || !matches!(bytes[10], b'T' | b't') {
        return false;
    }
    let time = &bytes[11..];
    let [h1, h2, b':', m1, m2, b':', s1, s2, ..] = *time else {
        return false;
    };
    let (Some(hour), Some(minute), Some(second)) =
        (digits(&[h1, h2]), digits(&[m1, m2]), digits(&[s1, s2]))
    else {
        return false;
    };
    let mut rest = &time[8..];
    if let [b'.', fraction @ ..] = rest {
        let length = fraction
            .iter()
            .take_while(|byte| byte.is_ascii_digit())
            .count();
        if length == 0 {
            return false;
        }
        rest = &fraction[length..];
    }
    // The offset, as minutes to add to reach UTC.
    let towards_utc: i64 = match rest {
        [b'Z' | b'z'] => 0,
        [sign @ (b'+' | b'-'), o1, o2, b':', p1, p2] => {
            let (Some(hours), Some(minutes)) = (digits(&[*o1, *o2]), digits(&[*p1, *p2])) else {
                return false;
            };
            if hours > 23 || minutes > 59 {
                return false;
            }
            let offset = i64::from(hours * 60 + minutes);
            if *sign == b'+' { -offset } else { offset }
        }
        _ => return false,
    };
    if hour > 23 || minute > 59 || second > 60 {
        return false;
    }
    if second == 60 {
        let utc = (i64::from(hour * 60 + minute) + towards_utc).rem_euclid(24 * 60);
        return utc == 23 * 60 + 59;
    }
    true
}

/// RFC 3986's `unreserved`, and RFC 3987's `ucschar` with it where the
/// reference is international.
fn unreserved(character: char, international: bool) -> bool {
    character.is_ascii_alphanumeric()
        || matches!(character, '-' | '.' | '_' | '~')
        || (international && ucschar(character))
}

/// RFC 3987's `ucschar`.
fn ucschar(character: char) -> bool {
    let value = u32::from(character);
    // Planes 1 to 13 but their last two code points, and the end of 14.
    let supplementary = (0x1_0000..0xE_0000).contains(&value) && value & 0xFFFF <= 0xFFFD;
    matches!(value, 0xA0..=0xD7FF | 0xF900..=0xFDCF | 0xFDF0..=0xFFEF | 0xE_1000..=0xE_FFFD)
        || supplementary
}

/// RFC 3987's `iprivate`.
fn iprivate(character: char) -> bool {
    matches!(
        u32::from(character),
        0xE000..=0xF8FF | 0xF_0000..=0xF_FFFD | 0x10_0000..=0x10_FFFD
    )
}

/// RFC 3986's `sub-delims`.
fn sub_delim(character: char) -> bool {
    matches!(
        character,
        '!' | '$' | '&' | '\'' | '(' | ')' | '*' | '+' | ',' | ';' | '='
    )
}

/// Whether every character of `text` is unreserved, a sub-delimiter, one
/// of `also`, or a percent-encoded octet; `private` admits RFC 3987's
/// private characters too (an `iquery`). Each `%` is held to its two
/// hexadecimal digits by the one decoder (`atomos_uri::percent`, decision
/// 0366); the digits are unreserved characters themselves.
fn run(text: &str, also: &[char], international: bool, private: bool) -> bool {
    atomos_uri::percent::read(text.as_bytes()).is_ok()
        && text.chars().all(|character| {
            character == '%'
                || unreserved(character, international)
                || sub_delim(character)
                || also.contains(&character)
                || (private && iprivate(character))
        })
}

/// RFC 3986's `IPv6address` (section 3.2.2).
fn ipv6(text: &str) -> bool {
    let (head, tail, compressed) = match text.split_once("::") {
        Some((head, tail)) => (head, tail, true),
        None => (text, "", false),
    };
    if compressed && tail.contains("::") {
        return false;
    }
    let groups = |part: &str| -> Option<(usize, bool)> {
        if part.is_empty() {
            return Some((0, false));
        }
        let pieces: Vec<&str> = part.split(':').collect();
        let mut count = 0;
        for (index, piece) in pieces.iter().enumerate() {
            if index + 1 == pieces.len() && piece.contains('.') {
                return ipv4(piece).then_some((count + 2, true));
            }
            if piece.is_empty()
                || piece.len() > 4
                || !piece.chars().all(|digit| digit.is_ascii_hexdigit())
            {
                return None;
            }
            count += 1;
        }
        Some((count, false))
    };
    let Some((before, ends_in_ipv4)) = groups(head) else {
        return false;
    };
    if compressed {
        let Some((after, _)) = groups(tail) else {
            return false;
        };
        // An IPv4 tail ends the address: none in the head of a `::`.
        !ends_in_ipv4 && before + after <= 7
    } else {
        before == 8
    }
}

/// RFC 3986's `IPv4address`: four decimal octets, none with a leading zero.
fn ipv4(text: &str) -> bool {
    let octets: Vec<&str> = text.split('.').collect();
    octets.len() == 4
        && octets.iter().all(|octet| {
            !octet.is_empty()
                && octet.len() <= 3
                && octet.bytes().all(|digit| digit.is_ascii_digit())
                && (octet.len() == 1 || !octet.starts_with('0'))
                && octet.parse::<u16>().is_ok_and(|value| value <= 255)
        })
}

/// RFC 3986's `IP-literal`'s inside: an `IPv6address` or an `IPvFuture`.
fn ip_literal(text: &str) -> bool {
    if let Some(future) = text.strip_prefix(['v', 'V']) {
        let Some((version, rest)) = future.split_once('.') else {
            return false;
        };
        return !version.is_empty()
            && version.chars().all(|digit| digit.is_ascii_hexdigit())
            && !rest.is_empty()
            && run(rest, &[':'], false, false)
            && !rest.contains('%');
    }
    ipv6(text)
}

/// RFC 3987's `iauthority`.
fn authority(text: &str) -> bool {
    let (userinfo, host_port) = match text.split_once('@') {
        Some((userinfo, rest)) => (Some(userinfo), rest),
        None => (None, text),
    };
    if userinfo.is_some_and(|userinfo| !run(userinfo, &[':'], true, false)) {
        return false;
    }
    let (host, port) = if let Some(literal) = host_port.strip_prefix('[') {
        let Some((inside, rest)) = literal.split_once(']') else {
            return false;
        };
        if !ip_literal(inside) {
            return false;
        }
        let port = match rest.strip_prefix(':') {
            Some(port) => port,
            None if rest.is_empty() => "",
            None => return false,
        };
        (None, port)
    } else {
        match host_port.split_once(':') {
            Some((host, port)) => (Some(host), port),
            None => (Some(host_port), ""),
        }
    };
    host.is_none_or(|host| run(host, &[], true, false))
        && port.bytes().all(|digit| digit.is_ascii_digit())
}

/// RFC 3987's `IRI-reference`: an IRI, or a reference relative to one.
fn iri_reference(text: &str) -> bool {
    let (rest, fragment) = text.split_once('#').unwrap_or((text, ""));
    if !run(fragment, &[':', '@', '/', '?'], true, false) {
        return false;
    }
    let (rest, query) = rest.split_once('?').unwrap_or((rest, ""));
    if !run(query, &[':', '@', '/', '?'], true, true) {
        return false;
    }
    // A scheme is what comes before the first `:`, where no `/` comes
    // before it; a relative reference's first segment holds no `:`.
    let first_segment_end = rest.find('/').unwrap_or(rest.len());
    let hierarchy = match rest[..first_segment_end].split_once(':') {
        Some((scheme, _)) => {
            let mut letters = scheme.chars();
            if !letters
                .next()
                .is_some_and(|first| first.is_ascii_alphabetic())
                || !letters.all(|letter| {
                    letter.is_ascii_alphanumeric() || matches!(letter, '+' | '-' | '.')
                })
            {
                return false;
            }
            &rest[scheme.len() + 1..]
        }
        None => rest,
    };
    let path = if let Some(after) = hierarchy.strip_prefix("//") {
        let end = after.find('/').unwrap_or(after.len());
        if !authority(&after[..end]) {
            return false;
        }
        &after[end..]
    } else {
        hierarchy
    };
    run(path, &[':', '@', '/'], true, false)
}

/// RFC 6531's `Mailbox`: a local part and a domain or an address literal,
/// within RFC 5321's lengths.
fn mailbox(text: &str) -> bool {
    let Some((local, domain)) = local_part(text) else {
        return false;
    };
    local.len() <= 64
        && if let Some(literal) = domain
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            address_literal(literal)
        } else {
            domain.len() <= 255 && !domain.is_empty() && domain.split('.').all(sub_domain)
        }
}

/// The local part of a mailbox and what follows its `@`.
fn local_part(text: &str) -> Option<(&str, &str)> {
    if let Some(quoted) = text.strip_prefix('"') {
        // A quoted string: printable ASCII but `"` and `\`, or UTF-8, each
        // `\` before one printable ASCII character.
        let mut characters = quoted.char_indices();
        while let Some((at, character)) = characters.next() {
            match character {
                '"' => {
                    let end = at + 2;
                    return text[end..]
                        .strip_prefix('@')
                        .map(|domain| (&text[..end], domain));
                }
                '\\' => {
                    characters
                        .next()
                        .filter(|(_, next)| (' '..='~').contains(next))?;
                }
                ' '..='~' => {}
                character if !character.is_ascii() => {}
                _ => return None,
            }
        }
        return None;
    }
    let (local, domain) = text.split_once('@')?;
    let atext = |character: char| {
        character.is_ascii_alphanumeric()
            || "!#$%&'*+-/=?^_`{|}~".contains(character)
            || !character.is_ascii()
    };
    local
        .split('.')
        .all(|atom| !atom.is_empty() && atom.chars().all(atext))
        .then_some((local, domain))
}

/// RFC 5321's `sub-domain`, its letters, digits and inner hyphens, with
/// RFC 6531's UTF-8 among them (a `U-label`), at most 63 octets.
fn sub_domain(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label.chars().all(|character| {
            character.is_ascii_alphanumeric() || character == '-' || !character.is_ascii()
        })
}

/// RFC 5321's `address-literal`'s inside: an IPv4 address, `IPv6:` and an
/// IPv6 address, or a standardised tag and its content.
fn address_literal(text: &str) -> bool {
    // RFC 5321's `Snum` is one to three digits up to 255, a leading zero
    // allowed, unlike RFC 3986's `dec-octet`.
    let octets: Vec<&str> = text.split('.').collect();
    if octets.len() == 4
        && octets.iter().all(|octet| {
            (1..=3).contains(&octet.len())
                && octet.bytes().all(|digit| digit.is_ascii_digit())
                && octet.parse::<u16>().is_ok_and(|value| value <= 255)
        })
    {
        return true;
    }
    if let Some(address) = text.strip_prefix("IPv6:") {
        return ipv6(address);
    }
    let Some((tag, content)) = text.split_once(':') else {
        return false;
    };
    // `Ldh-str`: letters, digits and hyphens, the last no hyphen.
    tag.bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        && tag
            .bytes()
            .last()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
        && !content.is_empty()
        && content
            .bytes()
            .all(|byte| matches!(byte, 33..=90 | 94..=126))
}

#[cfg(test)]
mod tests {
    use atomos_uri::Fault;

    use super::{Format, Judged, Unknown};

    /// What the format the schema names `word` says of `text`.
    fn judged(word: &str, text: &str) -> Judged {
        word.parse::<Format>()
            .unwrap_or_else(|unknown| panic!("{}", atomos_error::said(&unknown)))
            .judged(text)
    }

    /// Whether `text` holds to the format the schema names `word`.
    fn holds(word: &str, text: &str) -> bool {
        judged(word, text) == Judged::Holds
    }

    #[test]
    fn every_format_is_named_by_the_word_it_is_read_from() {
        for word in ["date-time", "date", "uri", "iri-reference", "idn-email"] {
            assert_eq!(word.parse::<Format>().map(Format::word), Ok(word));
        }
        assert_eq!("email".parse::<Format>(), Err(Unknown("email".to_owned())));
        assert_eq!(
            Unknown("regex".to_owned()).to_string(),
            "regex is not a format this checker holds"
        );
    }

    #[test]
    fn a_date_time_is_rfc_3339_s_with_its_leap_second_at_midnight_utc() {
        for valid in [
            "2026-10-07T12:00:00Z",
            "1963-06-19T08:30:06.283185Z",
            "2026-12-20t05:44:34+01:00",
            "1998-12-31T23:59:60Z",
            "1998-12-31T15:59:60.123-08:00",
            "2024-02-29T00:00:00z",
            "2000-02-29T00:00:00-00:00",
        ] {
            assert!(holds("date-time", valid), "{valid}");
        }
        for invalid in [
            "2026-10-07 12:00:00Z",
            "2026-10-07T12:00:00",
            "2026-13-07T12:00:00Z",
            "2023-02-29T00:00:00Z",
            "1900-02-29T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-10-00T00:00:00Z",
            "2026-10-07T24:00:00Z",
            "2026-10-07T12:60:00Z",
            "2026-10-07T12:00:61Z",
            "1998-12-31T23:58:60Z",
            "1998-12-31T22:59:60Z",
            "2026-10-07T12:00:00.Z",
            "2026-10-07T12:00:00+24:00",
            "2026-10-07T12:00:00+01:60",
            "2026-10-07T12:00:00+0100",
            "2026-10-07T12:00:00+0a:00",
            "2026-10-07T1a:00:00Z",
            "2026-1\u{663}-07T12:00:00Z",
            "2026-10-07T12:00Z",
            "2026-10-07T12-00:00Z",
        ] {
            assert!(!holds("date-time", invalid), "{invalid}");
        }
        assert!(holds("date", "2026-12-20"));
        assert!(!holds("date", "2026-12-20T00:00:00Z"));
        assert!(!holds("date", "20261220"));
    }

    #[test]
    fn a_uri_is_absolute_and_every_part_of_it_rfc_3986_s() {
        // Each holds as an IRI reference too: every URI is one.
        for valid in [
            "https://example.org/a/b?c=d#e",
            "urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1",
            "mailto:someone@example.org",
            "http://user:pw@[2001:db8::1]:8080/",
            "http://192.0.2.1/%41",
            "http://192.0.2.1/%e9%C3",
            "file:///etc/hosts",
            "http://example.org:/",
            "tag:",
        ] {
            assert!(holds("uri", valid), "{valid}");
            assert!(holds("iri-reference", valid), "{valid}");
        }
        // No URI, and no IRI reference either.
        for invalid in [
            "1http://example.org",
            "http://exa mple.org",
            "http://example.org/%4",
            "http://example.org/%zz",
            "http://example.org/%",
            "http://example.org/%+1",
            "http://example.org/%%41",
            "http://[2001:db8::1/",
            "http://[::1]x/",
            "http://example.org:80a/",
            "http://[vz.1]/",
            "http://[v1.]/",
            "http://[v1]/",
            "http://a@b@c/",
            "http://us%zz@host/",
            "http://host/?q=%zz",
            "h\u{e9}ttp://a",
        ] {
            assert!(!holds("uri", invalid), "{invalid}");
            assert!(!holds("iri-reference", invalid), "{invalid}");
        }
        // No URI, but an IRI reference: relative, or beyond ASCII.
        for relative_or_international in [
            "//example.org/relative",
            "relative/path",
            "https://\u{e9}xample.org",
        ] {
            assert!(
                !holds("uri", relative_or_international),
                "{relative_or_international}"
            );
            assert!(
                holds("iri-reference", relative_or_international),
                "{relative_or_international}"
            );
        }
    }

    /// Requirement: a document of others is not refused for a host atomos
    /// would not ask (the coordinator, 2026-12-29). Technique: partition,
    /// each host and port RFC 3986's grammar takes and atomos-uri refuses,
    /// and what neither takes. Oracle: RFC 3986 sections 3.2.2 and 3.2.3.
    #[test]
    fn a_uri_whose_host_only_atomos_uri_refuses_is_not_judged() {
        for (unjudged, fault) in [
            (
                "http://[v1.fe:80]/",
                Fault::Literal("[v1.fe:80]".to_owned()),
            ),
            ("http://127.1/", Fault::Numeric("127.1".to_owned())),
            ("http://a!b/", Fault::LabelByte(b'!')),
            ("http://h:99999/", Fault::Port("99999".to_owned())),
        ] {
            let Judged::Unjudged(error) = judged("uri", unjudged) else {
                panic!("{unjudged} is judged");
            };
            assert_eq!(error.fault, fault, "{unjudged}");
        }
        // Not the grammar's either, or not a host's fault: refused.
        for refused in [
            "http://exa mple.org/",
            "http://h:8a/",
            "//127.1/",
            "http://h/%zz",
            "1http://127.1/",
        ] {
            assert_eq!(judged("uri", refused), Judged::Fails, "{refused}");
        }
    }

    #[test]
    fn an_iri_reference_admits_relative_references_and_rfc_3987_s_characters() {
        for valid in [
            "https://\u{e9}xample.org/\u{30c6}\u{30b9}\u{30c8}",
            "../relative/path",
            "#fragment",
            "",
            "?q=\u{E000}",
            "//host/path",
            "https://github.com/openzfs/zfs/releases/tag/zfs-2.4.5",
        ] {
            assert!(holds("iri-reference", valid), "{valid}");
        }
        for invalid in [
            "a:b:\u{FFFF}",
            "#\u{E000}",
            "has space",
            "\\backslash",
            "x:y\"",
            "1a:b",
        ] {
            assert!(!holds("iri-reference", invalid), "{invalid}");
        }
    }

    #[test]
    fn an_ipv6_address_is_eight_groups_or_fewer_around_one_compression() {
        // As a URI's host, read by atomos-uri, and as an IRI's, by the
        // grammar here.
        for valid in [
            "http://[1:2:3:4:5:6:7:8]/",
            "http://[::]/",
            "http://[1::]/",
            "http://[::ffff:192.0.2.1]/",
            "http://[1:2:3:4:5:6:192.0.2.1]/",
        ] {
            assert!(holds("uri", valid), "{valid}");
            assert!(holds("iri-reference", valid), "{valid}");
        }
        for invalid in [
            "http://[1:2:3:4:5:6:7]/",
            "http://[1:2:3:4:5:6:7:8:9]/",
            "http://[1::2::3]/",
            "http://[12345::]/",
            "http://[1:2:3:4:5:6:7::8]/",
            "http://[::192.0.2.256]/",
            "http://[::01.2.3.4]/",
            "http://[192.0.2.1::]/",
            "http://[:1]/",
        ] {
            assert!(!holds("uri", invalid), "{invalid}");
            assert!(!holds("iri-reference", invalid), "{invalid}");
        }
    }

    #[test]
    fn an_email_is_rfc_6531_s_mailbox_within_rfc_5321_s_lengths() {
        for valid in [
            "someone@example.org",
            "first.last+tag@example.org",
            "\u{c2e4}\u{b840}@\u{c2e4}\u{b840}.\u{d14c}\u{c2a4}\u{d2b8}",
            "\"quoted @ local\"@example.org",
            "\"esc\\\"aped\"@example.org",
            "someone@[192.0.2.1]",
            "someone@[IPv6:2001:db8::1]",
            "someone@[tag:content]",
            "someone@[192.0.02.1]",
            "someone@[-x:content]",
        ] {
            assert!(holds("idn-email", valid), "{valid}");
        }
        for invalid in [
            "2962",
            "@example.org",
            "someone@",
            "some..one@example.org",
            ".someone@example.org",
            "some one@example.org",
            "someone@-example.org",
            "someone@example-.org",
            "someone@exa_mple.org",
            "someone@example..org",
            "\"unterminated@example.org",
            "\"bad\\\u{1}\"@example.org",
            "\"tab\t\"@example.org",
            "\"quoted\"example.org",
            "someone@[192.0.2.256]",
            "someone@[IPv6:1::2::3]",
            "someone@[tag:]",
            "someone@[1922.0.2.1]",
            "someone@[tag-:x]",
            "someone@[:x]",
            "someone@[nocolon]",
            "someone@[t\u{e9}g:x]",
            "someone@[tag:a[b]",
        ] {
            assert!(!holds("idn-email", invalid), "{invalid}");
        }
        assert!(!holds(
            "idn-email",
            &format!("{}@example.org", "a".repeat(65))
        ));
        assert!(!holds("idn-email", &format!("a@{}.org", "b".repeat(64))));
        assert!(!holds(
            "idn-email",
            &format!("a@{}", vec!["b".repeat(63); 5].join("."))
        ));
    }
}
