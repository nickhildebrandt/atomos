// SPDX-License-Identifier: Apache-2.0

//! The fast pattern: the one content of a rule its prefilter looks for,
//! chosen as Suricata 8 chooses it ("Suricata Fast Pattern Determination
//! Explained"), so that the engine's prefilter sees the pattern Suricata
//! would. A content the rule names `fast_pattern` is it. Otherwise, of
//! the positive contents -- the negated ones only where there is none --
//! those in the buffers of the highest priority, then the longest, then
//! the one of the highest pattern strength, then the one in the buffer
//! registered last, then the first. Where the documentation is silent --
//! each buffer's priority and the order buffers are registered in -- the
//! comparison with Suricata 8.0.9 in the lab decided (decision 0402 §7).

use crate::buffer::Buffer;
use crate::content::Chosen;
use crate::rule::{Inspection, Match};

/// A rule's fast pattern.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FastPattern {
    /// The inspection the content is in, by its place in the rule's.
    pub inspection: usize,
    /// The content's place among the inspection's matches.
    pub matched: usize,
    /// The buffer.
    pub buffer: Buffer,
    /// The bytes the prefilter looks for: the content's, or the part
    /// `fast_pattern:<offset>,<length>` names.
    pub pattern: Vec<u8>,
    /// Whether letters match either case.
    pub nocase: bool,
    /// Whether the rule named it `fast_pattern`, rather than the choice
    /// making it.
    pub explicit: bool,
}

/// A buffer's priority for the choice: the higher the sooner. Where the
/// documentation names it, its words; elsewhere what the comparison
/// observed.
pub(crate) const fn priority(buffer: Buffer) -> u8 {
    match buffer {
        // "The buffer http_method is an exception and has lower priority
        // than the general content buffer."
        Buffer::HttpMethod | Buffer::HttpStatCode => 0,
        Buffer::Payload => 1,
        // "Generally application layer buffers have a higher priority."
        _ => 2,
    }
}

/// Whether Suricata's prefilter holds patterns of `buffer`: a content
/// only there is never the fast pattern. `base64_data`'s alone it holds
/// none of (the comparison lab: a content of the payload is chosen over a
/// longer one of `base64_data`, and one of `file.magic` or a packet's
/// header over a longer one of the payload).
pub(crate) const fn prefiltered(buffer: Buffer) -> bool {
    !matches!(buffer, Buffer::Base64Data)
}

/// The buffers of the application layer in the order Suricata 8.0.9
/// registers them, the first the soonest: of two contents equal in
/// priority, length and strength in different buffers, the later
/// buffer's is the fast pattern ("the buffer ... that was registered
/// last"). The order is the comparison lab's, every pair of buffers that
/// can share a rule compared both ways round, alike either way; pairs
/// no rule can hold -- the request's and the response's, buffers of two
/// protocols -- are in no order but this list's.
const REGISTERED: [Buffer; 45] = [
    Buffer::FileMagic,
    Buffer::FileData,
    Buffer::HttpHostRaw,
    Buffer::HttpHost,
    Buffer::HttpUserAgent,
    Buffer::HttpCookie,
    Buffer::HttpHeaderRaw,
    Buffer::HttpStart,
    Buffer::HttpProtocol,
    Buffer::HttpLocation,
    Buffer::HttpServer,
    Buffer::HttpContentType,
    Buffer::HttpContentLen,
    Buffer::HttpConnection,
    Buffer::HttpReferer,
    Buffer::HttpAcceptLang,
    Buffer::HttpAcceptEnc,
    Buffer::HttpAccept,
    Buffer::HttpHeaderNames,
    Buffer::HttpRequestHeader,
    Buffer::HttpResponseHeader,
    Buffer::HttpHeader,
    Buffer::HttpRequestBody,
    Buffer::HttpResponseLine,
    Buffer::HttpRequestLine,
    Buffer::HttpUriRaw,
    Buffer::HttpUri,
    Buffer::Ja3String,
    Buffer::Ja3sHash,
    Buffer::Ja3Hash,
    Buffer::TlsRandom,
    Buffer::TlsCerts,
    Buffer::TlsCertFingerprint,
    Buffer::TlsCertSerial,
    Buffer::TlsCertSubject,
    Buffer::TlsCertIssuer,
    Buffer::TlsSni,
    Buffer::SshSoftware,
    Buffer::SshProto,
    Buffer::DnsQuery,
    Buffer::DcerpcStubData,
    Buffer::Icmpv4Header,
    Buffer::Icmpv6Header,
    Buffer::Ipv6Header,
    Buffer::Base64Data,
];

/// `buffer`'s place in [`REGISTERED`]; the payload's, the method's and
/// the status code's, which their priority sets apart, before every
/// other.
fn registered(buffer: Buffer) -> usize {
    REGISTERED
        .iter()
        .position(|listed| *listed == buffer)
        .map_or(0, |place| place + 1)
}

/// A pattern's strength (the documentation's Appendix A): from nought,
/// each byte not seen before in the pattern adds 3 for a letter, 4 for
/// another printable character or `0x00`, `0x01`, `0xFF`, and 6 for any
/// other; each byte seen before adds 1.
pub(crate) fn strength(pattern: &[u8]) -> u32 {
    let mut seen = [false; 256];
    pattern
        .iter()
        .map(|&byte| {
            let first = !seen[usize::from(byte)];
            seen[usize::from(byte)] = true;
            if !first {
                1
            } else if byte.is_ascii_alphabetic() {
                3
            } else if byte.is_ascii_graphic() || byte == b' ' || matches!(byte, 0x00 | 0x01 | 0xff)
            {
                4
            } else {
                6
            }
        })
        .sum()
}

/// The bytes a content's strength is scored on: a `nocase` content's
/// letters in lower case, as Suricata 8.0.9 scores it (the pinned set's
/// sids 2008883, 2010763 and 2025091 choose so; the documentation is
/// silent).
fn folded(content: &crate::content::Content) -> Vec<u8> {
    if content.nocase {
        content.pattern.to_ascii_lowercase()
    } else {
        content.pattern.clone()
    }
}

/// The fast pattern of a rule whose inspections are `inspections`; none
/// where no content can be one.
pub(crate) fn chosen(inspections: &[Inspection]) -> Option<FastPattern> {
    let contents: Vec<(usize, usize, &crate::content::Content)> = inspections
        .iter()
        .enumerate()
        .flat_map(|(index, inspection)| {
            inspection.matches.iter().enumerate().filter_map(
                move |(place, matched)| match matched {
                    Match::Content(content) => Some((index, place, content)),
                    _ => None,
                },
            )
        })
        .collect();
    let named = contents
        .iter()
        .find(|(_, _, content)| content.fast_pattern.is_some());
    let picked = if let Some(found) = named {
        *found
    } else {
        let usable: Vec<_> = contents
            .iter()
            .filter(|(index, _, _)| prefiltered(inspections[*index].buffer))
            .collect();
        let positive = usable.iter().any(|(_, _, content)| !content.negated);
        let candidates = usable
            .into_iter()
            .filter(|(_, _, content)| content.negated != positive);
        // The best by priority, length, strength and the buffer
        // registered last; the first of equals (max_by_key keeps the
        // last of equals, so the key is compared on the reversed list).
        *candidates.rev().max_by_key(|(index, _, content)| {
            let buffer = inspections[*index].buffer;
            (
                priority(buffer),
                content.pattern.len(),
                strength(&folded(content)),
                registered(buffer),
            )
        })?
    };
    let (inspection, matched, content) = picked;
    let pattern = match content.fast_pattern {
        Some(Chosen::Part { offset, length }) => {
            content.pattern[usize::from(offset)..usize::from(offset) + usize::from(length)].to_vec()
        }
        _ => content.pattern.clone(),
    };
    Some(FastPattern {
        inspection,
        matched,
        buffer: inspections[inspection].buffer,
        pattern,
        nocase: content.nocase,
        explicit: content.fast_pattern.is_some(),
    })
}

#[cfg(test)]
mod tests {
    use super::{chosen, strength};
    use crate::buffer::Buffer;
    use crate::content::{Chosen, Content};
    use crate::rule::{Inspection, Match};

    fn content(pattern: &str) -> Content {
        Content::read(&format!("\"{pattern}\"")).expect(pattern)
    }

    fn inspection(buffer: Buffer, contents: Vec<Content>) -> Inspection {
        Inspection {
            buffer,
            transforms: Vec::new(),
            matches: contents.into_iter().map(Match::Content).collect(),
        }
    }

    /// Verifies: REQ-IDS-6. Technique: partition. Oracle: specification.
    /// A pattern's strength is the documentation's Appendix A: letters 3,
    /// other printable bytes and 0x00, 0x01, 0xFF 4, every other byte 6,
    /// each repeated byte 1.
    #[test]
    fn a_pattern_s_strength_is_the_documentation_s() {
        assert_eq!(strength(b"aab"), 3 + 1 + 3);
        assert_eq!(strength(b"1 \x00\x01\xff"), 4 * 5);
        assert_eq!(strength(b"\x02\x02\x80"), 6 + 1 + 6);
        assert_eq!(strength(b""), 0);
    }

    /// Verifies: REQ-IDS-6. Technique: decision-table. Oracle: specification.
    /// The fast pattern follows the documentation's steps: the content
    /// named `fast_pattern` (its part where it names one); else the
    /// positive contents of the highest priority -- an application
    /// buffer's above the payload's, the method's below it -- then the
    /// longest, then the strongest, then the first; negated contents only
    /// where there is no positive one; none in a buffer no prefilter
    /// holds.
    #[test]
    fn the_fast_pattern_follows_the_documentation_s_steps() {
        let pick = |inspections: &[Inspection]| {
            chosen(inspections).map(|found| {
                (
                    found.buffer,
                    String::from_utf8_lossy(&found.pattern).into_owned(),
                    found.explicit,
                )
            })
        };
        let mut named = content("abcdef");
        named.fast_pattern = Some(Chosen::Part {
            offset: 2,
            length: 3,
        });
        assert_eq!(
            pick(&[inspection(
                Buffer::HttpUri,
                vec![content("a much longer one"), named]
            )]),
            Some((Buffer::HttpUri, "cde".to_owned(), true))
        );
        assert_eq!(
            pick(&[
                inspection(Buffer::Payload, vec![content("a longer pattern")]),
                inspection(Buffer::HttpUri, vec![content("short")]),
            ]),
            Some((Buffer::HttpUri, "short".to_owned(), false))
        );
        assert_eq!(
            pick(&[
                inspection(Buffer::HttpMethod, vec![content("POST")]),
                inspection(Buffer::Payload, vec![content("ab")]),
            ]),
            Some((Buffer::Payload, "ab".to_owned(), false))
        );
        assert_eq!(
            pick(&[inspection(
                Buffer::HttpUri,
                vec![content("aaaa"), content("abcd"), content("abc")]
            )]),
            Some((Buffer::HttpUri, "abcd".to_owned(), false))
        );
        assert_eq!(
            pick(&[inspection(
                Buffer::HttpUri,
                vec![content("abcd"), content("dcba")]
            )]),
            Some((Buffer::HttpUri, "abcd".to_owned(), false))
        );
        let mut negated = content("a negated longer one");
        negated.negated = true;
        assert_eq!(
            pick(&[inspection(
                Buffer::HttpUri,
                vec![negated.clone(), content("pos")]
            )]),
            Some((Buffer::HttpUri, "pos".to_owned(), false))
        );
        assert_eq!(
            pick(&[inspection(Buffer::HttpUri, vec![negated])]),
            Some((Buffer::HttpUri, "a negated longer one".to_owned(), false))
        );
        assert_eq!(
            pick(&[inspection(Buffer::Base64Data, vec![content("decoded")])]),
            None
        );
        assert_eq!(pick(&[]), None);
    }

    /// Verifies: REQ-IDS-6. Technique: decision-table. Oracle: observation.
    /// Where the documentation is silent, Suricata 8.0.9's choice (the
    /// comparison lab): a `nocase` content's strength scored in lower
    /// case, so that the first of two equals wins; of equals in two
    /// buffers, the one registered later; a packet's header and
    /// `file.magic` prefiltered above the payload.
    #[test]
    fn the_fast_pattern_is_suricata_s_where_the_documentation_is_silent() {
        let pick = |inspections: &[Inspection]| {
            chosen(inspections).map(|found| (found.buffer, found.pattern))
        };
        let mut folded = content("aBcA");
        folded.nocase = true;
        let mut plain = content("abcd");
        plain.nocase = true;
        assert_eq!(
            pick(&[inspection(Buffer::Payload, vec![folded, plain.clone()])]),
            Some((Buffer::Payload, b"abcd".to_vec()))
        );
        assert_eq!(
            pick(&[inspection(Buffer::Payload, vec![content("aBcA"), plain])]),
            Some((Buffer::Payload, b"aBcA".to_vec()))
        );
        for (earlier, later) in [
            (Buffer::HttpUserAgent, Buffer::HttpHeader),
            (Buffer::HttpRequestBody, Buffer::HttpUri),
            (Buffer::TlsCertSerial, Buffer::TlsSni),
        ] {
            for inspections in [
                [
                    inspection(earlier, vec![content("qz")]),
                    inspection(later, vec![content("qz")]),
                ],
                [
                    inspection(later, vec![content("qz")]),
                    inspection(earlier, vec![content("qz")]),
                ],
            ] {
                assert_eq!(pick(&inspections).map(|found| found.0), Some(later));
            }
        }
        for header in [Buffer::Ipv6Header, Buffer::Icmpv4Header, Buffer::FileMagic] {
            assert_eq!(
                pick(&[
                    inspection(Buffer::Payload, vec![content("abcdef")]),
                    inspection(header, vec![content("qz")]),
                ]),
                Some((header, b"qz".to_vec()))
            );
        }
    }

    /// Verifies: REQ-IDS-6. Technique: exhaustive. Oracle: specification.
    /// Every buffer of the application layer has its one place in the
    /// order of registration; the payload, the method and the status code,
    /// which their priority sets apart, none.
    #[test]
    fn every_application_buffer_has_one_place_of_registration() {
        for buffer in crate::buffer::ALL {
            let listed = super::REGISTERED
                .iter()
                .filter(|listed| **listed == buffer)
                .count();
            let apart = matches!(
                buffer,
                Buffer::Payload | Buffer::HttpMethod | Buffer::HttpStatCode
            );
            assert_eq!(listed, usize::from(!apart), "{buffer}");
        }
    }
}
