// SPDX-License-Identifier: Apache-2.0

//! Suricata 8's rule language read into one typed, normal form (decision
//! 0402): the reader of the rules atomos's intrusion detection engine
//! runs. Pure: no input or output, no clock.
//!
//! - **The specification** is Suricata 8's own documentation ("Suricata
//!   Rules"); where it is silent, Suricata 8.0.9's behaviour observed in
//!   the comparison lab decides. The reader is written new: nothing of
//!   Suricata's code is taken over or read (decision 0402 §7).
//! - **The carried set is the census, not a guess:** every option, header
//!   protocol and action an enabled rule of the pinned ET Open set uses
//!   (`tests/fixtures/et-open`), each keyword its own type -- and the
//!   older spellings the documentation keeps (`http_uri`, `dns_query`,
//!   `file_data`, ...), read into their one form. A keyword is added to
//!   the set only with its typed form and its tests. Carried now: the
//!   action `alert`; the protocols `ip`, `tcp`, `tcp-pkt`, `tcp-stream`,
//!   `udp`, `icmp`, `http`, `http1`, `http2`, `dns`, `tls`, `smtp`,
//!   `ftp`, `ftp-data`, `ssh`, `smb`, `dcerpc`, `rdp`, `sip`, `telnet`,
//!   `ike`, `snmp` and `bittorrent-dht`; the sticky buffers of HTTP, TLS
//!   (with JA3), DNS, SSH, DCERPC, files, packet headers and the payload
//!   ([`Buffer`]); the transforms ([`Transform`]); `content` and its
//!   modifiers, `pcre`, `bsize`, `isdataat`, the byte keywords,
//!   `base64_decode`, `asn1` ([`Match`]); `flow`, `flowbits`, `xbits`,
//!   `flowint`, `stream_size`, `app-layer-protocol`, `app-layer-event`,
//!   `flags`, `ip_proto` and the tests of one value -- `dsize`, `urilen`,
//!   `itype`, `icode`, `icmp_id`, `icmp_seq`, `window`, `filesize`,
//!   `snmp.version`, `http2.window`, `http2.frametype`, `tls.version`,
//!   `dcerpc.iface`, `dcerpc.opnum`, `ftpbounce` ([`Condition`]);
//!   `threshold`, `detection_filter`, `tag`, `target`, `noalert`; and
//!   `msg`, `sid`, `rev`, `gid`, `priority`, `classtype`, `reference`,
//!   `metadata`. The census's goldens count each.
//! - **A rule outside the set is refused whole** ([`Refusal`]): with its
//!   sid, its place and the keyword, protocol or part named, so that the
//!   engine counts the refusals per keyword and says them. Never a rule
//!   read in part, never one dropped in silence. Suricata's own refusals
//!   at load are this reader's too: a content modifier with no content
//!   of its buffer before it, modifiers that conflict, a `depth` or
//!   `within` shorter than its content, a transform with no sticky buffer
//!   or after a transformed match, a content needing more of its buffer
//!   than a `bsize` after it allows, `rawbytes` on another buffer's
//!   content than the payload's, a hash's text of another length, a rule
//!   of both a request's and a response's buffers; of two rules of a gid
//!   and sid, the one of the older `rev`.
//! - **One normal form** ([`Rule`]): the header's addresses and ports as
//!   the sets they name, variables resolved by the caller's table
//!   ([`Variables`]); every content bound to its buffer ([`Inspection`])
//!   with its modifiers and the buffer's transforms in order, whether a
//!   sticky buffer or an older modifier named it; a `pcre`'s buffer flag
//!   read as its buffer, its expression kept as written for the one
//!   pattern engine; the fast pattern ([`FastPattern`]) chosen as
//!   Suricata 8 chooses it. Written back ([`Rule`]'s `Display`), the form
//!   reads as itself.
//! - **Licences:** the reader is atomos's, Apache-2.0. ET Open's enabled
//!   rules, the census's source and the tests' data, are BSD-licensed
//!   (Emerging Threats' `LICENSE`: sids 2000000-2799999, every enabled
//!   rule of the pinned set); Suricata is GPL-2.0-only and nothing of it
//!   is in atomos.
//!
//! A rule read, and one refused:
//!
//! ```
//! use atomos_intrusion_rules::{Classifications, Context, Variables, rules};
//!
//! let context = Context {
//!     variables: Variables::new()
//!         .address("HOME_NET", "[192.168.0.0/16]")
//!         .address("EXTERNAL_NET", "!$HOME_NET"),
//!     classifications: Classifications::read(
//!         "config classification: trojan-activity,A Network Trojan was detected,1\n",
//!     )?,
//! };
//! let file = r#"alert dns $HOME_NET any -> any any (msg:"a known name"; dns.query; dotprefix; content:".example.org"; nocase; endswith; classtype:trojan-activity; sid:2000001; rev:1;)
//! alert http any any -> any any (msg:"by Lua"; lua:check.lua; sid:2000002; rev:1;)
//! "#;
//! let read = rules(file, &context);
//! let rule = &read.rules[0].rule;
//! assert_eq!(rule.sid, 2_000_001);
//! let fast = rule.fast_pattern.as_ref().expect("a fast pattern");
//! assert_eq!(fast.pattern, b".example.org");
//! assert_eq!(read.refusals[0].sid, Some(2_000_002));
//! assert_eq!(read.refusals[0].to_string(), "the rule with sid 2000002 at line 2, column 46: keyword lua: outside the carried set");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

mod buffer;
mod bytes;
mod config;
mod content;
mod fast_pattern;
mod header;
mod integer;
mod packet;
mod pcre;
mod refusal;
mod rule;
mod scan;
mod state;
mod transform;

pub use buffer::{Buffer, Side};
pub use bytes::{
    Asn1, Base, Base64Decode, ByteExtract, ByteJump, ByteMath, ByteOrder, ByteTest, DataAt,
    JumpStart, Operand, Operator,
};
pub use config::{Classification, Classifications, References};
pub use content::{Chosen, Content};
pub use fast_pattern::FastPattern;
pub use header::{Action, Addresses, Direction, Ports, Protocol, Variables};
pub use integer::Comparison;
pub use packet::{FrameType, Interface, Test};
pub use pcre::{Flags, Pcre};
pub use refusal::{Reason, Refusal, Subject};
pub use rule::{Condition, Context, Inspection, Match, Reference, Rule};
pub use state::{
    AppLayerEvent, AppLayerProtocol, BitCommand, DetectionFilter, Establishment, Flow,
    FlowDirection, Flowbits, Flowint, FragmentReassembly, IpProtocol, StreamReassembly, StreamSize,
    Tag, Target, TcpFlags, Threshold, ThresholdMode, Xbits,
};
pub use transform::Transform;

/// A rule read, with the place its text begins at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Carried {
    /// Where the rule's text begins.
    pub at: atomos_text_location::Location,
    /// The rule.
    pub rule: Rule,
}

/// What a rules file holds: the rules read and the rules refused, each in
/// the file's order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Reading {
    /// The rules carried.
    pub rules: Vec<Carried>,
    /// The rules refused, each whole.
    pub refusals: Vec<Refusal>,
}

/// Every rule of a rules file -- one rule a line, a line continued by a
/// backslash, `#` beginning a comment or a rule left out -- read against
/// `context`: each carried, or refused whole. A gid and sid read again
/// are Suricata 8.0.9's as it loads them: the rule of the newer `rev`
/// carried and the other refused, the later refused where its `rev` is no
/// newer.
#[must_use]
pub fn rules(file: &str, context: &Context) -> Reading {
    let lines = atomos_text_location::Lines::of(file);
    // Each rule in the file's order; for each gid and sid carried, its
    // place in the order, its rev and the byte its sid begins at.
    let mut read: Vec<Result<Carried, Refusal>> = Vec::new();
    let mut seen = std::collections::BTreeMap::new();
    for text in scan::rules(file) {
        let at = lines.location(text.start());
        match rule::read_one(&text, context) {
            Ok((rule, sid_at)) => {
                let again = |at: usize, reason: String| Refusal {
                    sid: Some(rule.sid),
                    at: lines.location(at),
                    subject: Subject::Keyword("sid".to_owned()),
                    reason: Reason::Misplaced(reason),
                };
                match seen.get(&(rule.gid, rule.sid)).copied() {
                    Some((_, rev, _)) if rule.rev <= rev => read.push(Err(again(
                        sid_at,
                        format!(
                            "gid {} and sid {} are a rule's before this one, of rev {rev}, and rev {} is no newer",
                            rule.gid, rule.sid, rule.rev
                        ),
                    ))),
                    earlier => {
                        if let Some((place, _, earlier_at)) = earlier
                            && let Some(slot) = read.get_mut(place)
                        {
                            *slot = Err(again(
                                earlier_at,
                                format!(
                                    "gid {} and sid {} are read again at line {}, of the newer rev {}",
                                    rule.gid,
                                    rule.sid,
                                    at.line(),
                                    rule.rev
                                ),
                            ));
                        }
                        seen.insert((rule.gid, rule.sid), (read.len(), rule.rev, sid_at));
                        read.push(Ok(Carried { at, rule }));
                    }
                }
            }
            Err((refused, sid)) => read.push(Err(refused.of(sid, &lines))),
        }
    }
    let mut reading = Reading::default();
    for one in read {
        match one {
            Ok(carried) => reading.rules.push(carried),
            Err(refusal) => reading.refusals.push(refusal),
        }
    }
    reading
}
