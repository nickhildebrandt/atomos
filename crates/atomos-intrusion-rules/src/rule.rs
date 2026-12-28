// SPDX-License-Identifier: Apache-2.0

//! A rule in its normal form, and its reading: the header's sets, the
//! identity and the description, the tests outside any buffer, and each
//! buffer inspected with its transforms and its matches in order -- every
//! content bound to its buffer, whether a sticky buffer named it or an
//! older modifier looked back to it -- and the fast pattern chosen as
//! Suricata 8 chooses it. What the reading refuses is refused whole.

use std::fmt;

use atomos_text_location::Lines;

use crate::buffer::{Buffer, Layer, Side};
use crate::bytes::{
    Asn1, Base64Decode, ByteExtract, ByteJump, ByteMath, ByteTest, DataAt, Operand,
};
use crate::config::Classifications;
use crate::content::{Chosen, Content, unquoted};
use crate::fast_pattern::{self, FastPattern};
use crate::header::{Action, Addresses, Direction, Ports, Protocol, Unread, Variables};
use crate::integer::Comparison;
use crate::packet::Test;
use crate::pcre::Pcre;
use crate::refusal::{Error, Reason, Refusal, Refused, Subject};
use crate::scan::{self, Item, Word};
use crate::state::{
    AppLayerEvent, AppLayerProtocol, DetectionFilter, Flow, Flowbits, Flowint, IpProtocol,
    ProtocolMatch, StreamSize, Tag, Target, TcpFlags, Threshold, Xbits,
};
use crate::transform::Transform;

/// What a rule set is read against: the variables its headers name and
/// the classes its `classtype`s name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Context {
    /// The address and port groups.
    pub variables: Variables,
    /// The classes of `classification.config`.
    pub classifications: Classifications,
}

/// A rule's reference: a system and an identifier in it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Reference {
    /// The system, in lower case: `url`, `cve`, `md5`, ...
    pub system: String,
    /// The identifier, as written.
    pub identifier: String,
}

/// A test of the rule outside any buffer, in the rule's order.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Condition {
    /// `flow`.
    Flow(Flow),
    /// `flowbits`.
    Flowbits(Flowbits),
    /// `xbits`.
    Xbits(Xbits),
    /// `flowint`.
    Flowint(Flowint),
    /// `stream_size`.
    StreamSize(StreamSize),
    /// `app-layer-protocol`.
    AppLayerProtocol(AppLayerProtocol),
    /// `app-layer-event`.
    AppLayerEvent(AppLayerEvent),
    /// `flags`, or its newer name `tcp.flags`.
    TcpFlags(TcpFlags),
    /// `ip_proto`.
    IpProtocol(IpProtocol),
    /// A test of one value: `dsize`, `itype`, `urilen`, ...
    Test(Test),
}

impl fmt::Display for Condition {
    /// The option as written.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Flow(flow) => write!(formatter, "flow:{flow};"),
            Self::Flowbits(flowbits) => write!(formatter, "flowbits:{flowbits};"),
            Self::Xbits(xbits) => write!(formatter, "xbits:{xbits};"),
            Self::Flowint(flowint) => write!(formatter, "flowint:{flowint};"),
            Self::StreamSize(size) => write!(formatter, "stream_size:{size};"),
            Self::AppLayerProtocol(protocol) => write!(formatter, "app-layer-protocol:{protocol};"),
            Self::AppLayerEvent(event) => write!(formatter, "app-layer-event:{event};"),
            Self::TcpFlags(flags) => write!(formatter, "flags:{flags};"),
            Self::IpProtocol(protocol) => write!(formatter, "ip_proto:{protocol};"),
            Self::Test(test) => write!(formatter, "{test}"),
        }
    }
}

/// A match in a buffer, in the rule's order.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Match {
    /// `content` with its modifiers.
    Content(Content),
    /// `pcre`.
    Pcre(Pcre),
    /// `bsize`: the buffer's size.
    Size(Comparison),
    /// `isdataat`.
    DataAt(DataAt),
    /// `byte_test`.
    ByteTest(ByteTest),
    /// `byte_jump`.
    ByteJump(ByteJump),
    /// `byte_extract`.
    ByteExtract(ByteExtract),
    /// `byte_math`.
    ByteMath(ByteMath),
    /// `base64_decode`: what `base64_data` then inspects.
    Base64Decode(Base64Decode),
    /// `asn1`.
    Asn1(Asn1),
}

impl fmt::Display for Match {
    /// The option as written.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Content(content) => write!(formatter, "{content}"),
            Self::Pcre(pcre) => write!(formatter, "{pcre}"),
            Self::Size(comparison) => write!(formatter, "bsize:{comparison};"),
            Self::DataAt(at) => write!(formatter, "isdataat:{at};"),
            Self::ByteTest(test) => write!(formatter, "byte_test:{test};"),
            Self::ByteJump(jump) => write!(formatter, "byte_jump:{jump};"),
            Self::ByteExtract(extract) => write!(formatter, "byte_extract:{extract};"),
            Self::ByteMath(math) => write!(formatter, "byte_math:{math};"),
            Self::Base64Decode(decode) => {
                let written = decode.to_string();
                if written.is_empty() {
                    formatter.write_str("base64_decode;")
                } else {
                    write!(formatter, "base64_decode:{written};")
                }
            }
            Self::Asn1(asn1) => write!(formatter, "asn1:{asn1};"),
        }
    }
}

/// A buffer the rule inspects: its transforms in order, then its
/// matches in order.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Inspection {
    /// The buffer.
    pub buffer: Buffer,
    /// The transforms, applied in order before any match.
    pub transforms: Vec<Transform>,
    /// The matches.
    pub matches: Vec<Match>,
}

/// A rule in its normal form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// The action.
    pub action: Action,
    /// The protocol.
    pub protocol: Protocol,
    /// The source's addresses.
    pub source: Addresses,
    /// The source's ports.
    pub source_ports: Ports,
    /// The direction.
    pub direction: Direction,
    /// The destination's addresses.
    pub destination: Addresses,
    /// The destination's ports.
    pub destination_ports: Ports,
    /// `gid`: the generator, 1 where the rule names none.
    pub gid: u32,
    /// `sid`: the rule's number.
    pub sid: u32,
    /// `rev`: its revision, 0 where it names none.
    pub rev: u32,
    /// `msg`: what the alert says.
    pub message: Option<String>,
    /// `classtype`: its class, a name of the context's classes.
    pub classtype: Option<String>,
    /// `priority`, where the rule names one.
    pub priority: Option<u8>,
    /// `reference`s, in order.
    pub references: Vec<Reference>,
    /// `metadata`'s pairs of a key and a value, in order.
    pub metadata: Vec<(String, String)>,
    /// `target`: which side the alert names the target.
    pub target: Option<Target>,
    /// Whether a match alerts: `noalert` and `flowbits:noalert` say no.
    pub alerts: bool,
    /// The tests outside any buffer, in order.
    pub conditions: Vec<Condition>,
    /// The buffers inspected, in the order the rule first names them.
    pub inspections: Vec<Inspection>,
    /// `threshold`.
    pub threshold: Option<Threshold>,
    /// `detection_filter`.
    pub detection_filter: Option<DetectionFilter>,
    /// `tag`.
    pub tag: Option<Tag>,
    /// The fast pattern, as Suricata 8 chooses it: none for a rule with
    /// no content.
    pub fast_pattern: Option<FastPattern>,
}

/// The byte a word begins at, as a refusal of the header.
fn header_refused(at: usize, reason: Reason) -> Refused {
    Refused {
        at,
        subject: Subject::Header,
        reason,
    }
}

/// The header's set a word names, refused as the header.
fn header_set<T>(
    word: &Word<'_>,
    read: impl FnOnce(&str) -> Result<T, Unread>,
) -> Result<T, Refused> {
    read(word.text).map_err(|unread| {
        header_refused(
            word.at,
            match unread {
                Unread::Malformed(why) => Reason::Malformed(why),
                Unread::Unresolved(name) => Reason::Unresolved(name),
            },
        )
    })
}

/// The rule being read: its parts so far, the buffer open, and the last
/// content its modifiers apply to.
struct Reader<'c> {
    /// The context.
    context: &'c Context,
    /// The rule so far, its header read.
    rule: Rule,
    /// Whether the rule has named its sid, its message, its revision ...
    named: Vec<&'static str>,
    /// The inspection a sticky buffer opened; none for the payload by
    /// default.
    open: Option<usize>,
    /// The last content: its inspection and its place there.
    last: Option<(usize, usize)>,
    /// The variables `byte_extract` and `byte_math` defined so far, in
    /// rule order.
    defined: Vec<String>,
    /// Whether a `base64_decode` came since the last `base64_data`.
    decoded: bool,
}

impl Reader<'_> {
    /// The untransformed inspection of `buffer`, made where there is none.
    fn inspection(&mut self, buffer: Buffer) -> usize {
        if let Some(index) =
            self.rule.inspections.iter().position(|inspection| {
                inspection.buffer == buffer && inspection.transforms.is_empty()
            })
        {
            return index;
        }
        self.instance(buffer, Vec::new())
    }

    /// A new inspection of `buffer` through `transforms`.
    fn instance(&mut self, buffer: Buffer, transforms: Vec<Transform>) -> usize {
        self.rule.inspections.push(Inspection {
            buffer,
            transforms,
            matches: Vec::new(),
        });
        self.rule.inspections.len() - 1
    }

    /// The inspection a match goes into: the one a sticky buffer opened,
    /// or the payload's.
    fn current(&mut self) -> usize {
        match self.open {
            Some(index) => index,
            None => self.inspection(Buffer::Payload),
        }
    }

    /// `option` pushed into the current inspection.
    fn push(&mut self, matched: Match) {
        let index = self.current();
        self.rule.inspections[index].matches.push(matched);
    }

    /// The last content, which a modifier applies to: whatever came
    /// between them, but under a sticky buffer one of its buffer -- for
    /// `fast_pattern` one of any buffer but the payload -- as Suricata
    /// 8.0.9 holds it (the comparison lab: "nocase needs preceding content
    /// option" after another sticky buffer, "`fast_pattern` found inside the
    /// rule, without a content context" after a content of the payload;
    /// the pinned set's sids 2066553 and 2072110 name `fast_pattern` after
    /// another sticky buffer, for the content before it, and load).
    fn last_content(&mut self, item: &Item<'_>) -> Result<&mut Content, Refused> {
        let fast_pattern = item.name.eq_ignore_ascii_case("fast_pattern");
        let found = self
            .last
            .filter(|(inspection, _)| {
                let buffer = self.rule.inspections[*inspection].buffer;
                self.open.is_none_or(|open| {
                    if fast_pattern {
                        buffer != Buffer::Payload
                    } else {
                        buffer == self.rule.inspections[open].buffer
                    }
                })
            })
            .map(|(inspection, place)| &mut self.rule.inspections[inspection].matches[place]);
        // The last match recorded is always a content.
        let Some(Match::Content(content)) = found else {
            return Err(item.refused(Reason::Misplaced(
                "a content modifier follows a content of the buffer open".to_owned(),
            )));
        };
        Ok(content)
    }

    /// Whether `keyword` was named before; it is now.
    fn once(&mut self, item: &Item<'_>, keyword: &'static str) -> Result<(), Refused> {
        if self.named.contains(&keyword) {
            return Err(item.refused(Reason::Misplaced(format!(
                "{keyword} is named once in a rule"
            ))));
        }
        self.named.push(keyword);
        Ok(())
    }

    /// One option read into the rule.
    fn option(&mut self, item: &Item<'_>) -> Result<(), Refused> {
        let name = item.name.to_ascii_lowercase();
        let value = item.value.map(|value| value.text);
        let malformed = |why: String| item.refused(Reason::Malformed(why));
        let unread = |error: Error| item.refused(Reason::from(error));
        if let Some(buffer) = Buffer::sticky(&name) {
            if value.is_some() {
                return Err(malformed(format!(
                    "{name} takes no value: a direction after a buffer is outside the carried set"
                )));
            }
            // What Suricata 8.0.9 holds `base64_data` to (the comparison
            // lab): a `base64_decode` before it since the last one ("seen
            // without preceding base64_decode"), and after it no buffer but
            // the payload or itself ("Rule buffer cannot be reset after
            // base64_data").
            let open = self.open.map(|index| self.rule.inspections[index].buffer);
            if buffer == Buffer::Base64Data {
                if !self.decoded {
                    return Err(item.refused(Reason::Misplaced(
                        "base64_data follows a base64_decode, one for each".to_owned(),
                    )));
                }
                self.decoded = false;
            } else if buffer != Buffer::Payload && open == Some(Buffer::Base64Data) {
                return Err(item.refused(Reason::Misplaced(format!(
                    "{buffer} follows base64_data: pkt_data comes between"
                ))));
            }
            let opened = if buffer == Buffer::Payload {
                None
            } else if buffer.is_multiple() {
                Some(self.instance(buffer, Vec::new()))
            } else {
                Some(self.inspection(buffer))
            };
            self.open = opened;
            return Ok(());
        }
        if let Some(buffer) = Buffer::looking_back(&name) {
            return self.look_back(item, buffer);
        }
        if let Some(transform) = Transform::named(&name) {
            return self.transform(item, transform, value);
        }
        if let Some(test) = Test::read(&name, value) {
            self.rule
                .conditions
                .push(Condition::Test(test.map_err(unread)?));
            return Ok(());
        }
        if self.meta(item, &name, value)?
            || self.payload(item, &name, value)?
            || self.modifier(item, &name, value)?
        {
            return Ok(());
        }
        self.state(item, &name, value)
    }

    /// A value the keyword needs.
    fn needed<'v>(item: &Item<'_>, value: Option<&'v str>) -> Result<&'v str, Refused> {
        value.ok_or_else(|| {
            item.refused(Reason::Malformed(format!(
                "{} takes a value",
                item.name.to_ascii_lowercase()
            )))
        })
    }

    /// No value, as the keyword takes none.
    fn bare(item: &Item<'_>, value: Option<&str>) -> Result<(), Refused> {
        match value {
            None => Ok(()),
            Some(_) => Err(item.refused(Reason::Malformed(format!(
                "{} takes no value",
                item.name.to_ascii_lowercase()
            )))),
        }
    }

    /// An older content modifier: the last content moved into its buffer.
    fn look_back(&mut self, item: &Item<'_>, buffer: Buffer) -> Result<(), Refused> {
        Self::bare(item, item.value.map(|value| value.text))?;
        let (inspection, place) = self.last.ok_or_else(|| {
            item.refused(Reason::Misplaced(
                "a content modifier follows a content".to_owned(),
            ))
        })?;
        let from = self.rule.inspections[inspection].buffer;
        if from != Buffer::Payload || place + 1 != self.rule.inspections[inspection].matches.len() {
            return Err(item.refused(Reason::Misplaced(format!(
                "{} looks back to a content of the payload's, the last match, and this one is in {from}",
                item.name.to_ascii_lowercase()
            ))));
        }
        let moved = self.rule.inspections[inspection].matches.remove(place);
        let target = self.inspection(buffer);
        self.rule.inspections[target].matches.push(moved);
        self.last = Some((target, self.rule.inspections[target].matches.len() - 1));
        if self.rule.inspections[inspection].matches.is_empty() {
            self.rule.inspections.remove(inspection);
            let shift = |index: usize| if index > inspection { index - 1 } else { index };
            self.last = self.last.map(|(index, place)| (shift(index), place));
            self.open = self.open.map(shift);
        }
        Ok(())
    }

    /// A transform of the sticky buffer open: before its first match, one
    /// more step of its inspection; after a match of the buffer
    /// untransformed, as Suricata 8.0.9 reads it, a new inspection of the
    /// buffer through this transform alone, for the matches that follow;
    /// after a match of a transformed buffer, refused, as Suricata 8.0.9
    /// refuses it ("transforms must directly follow stickybuffers").
    fn transform(
        &mut self,
        item: &Item<'_>,
        transform: Transform,
        value: Option<&str>,
    ) -> Result<(), Refused> {
        Self::bare(item, value)?;
        let index = self.open.ok_or_else(|| {
            item.refused(Reason::Misplaced(
                "a transform follows a sticky buffer".to_owned(),
            ))
        })?;
        let inspection = &mut self.rule.inspections[index];
        if inspection.buffer == Buffer::Base64Data {
            return Err(item.refused(Reason::Misplaced(
                "a transform follows a sticky buffer other than base64_data".to_owned(),
            )));
        }
        if inspection.matches.is_empty() {
            inspection.transforms.push(transform);
            return Ok(());
        }
        if !inspection.transforms.is_empty() {
            return Err(item.refused(Reason::Misplaced(format!(
                "a transform follows a sticky buffer, or a match of {} untransformed",
                inspection.buffer
            ))));
        }
        let buffer = inspection.buffer;
        self.open = Some(self.instance(buffer, vec![transform]));
        Ok(())
    }

    /// The class a `classtype` names, of the two where the rule named one
    /// before: the one of the higher priority, as Suricata 8.0.9 takes it
    /// ("duplicated 'classtype' keyword detected. Using instance with
    /// highest priority"); two of one priority are refused, as the lab
    /// did not say which it takes.
    fn class(&self, item: &Item<'_>, class: &str) -> Result<String, Refused> {
        let Some(earlier) = &self.rule.classtype else {
            return Ok(class.to_owned());
        };
        let classes = &self.context.classifications.classes;
        let priority = |name: &str| classes.get(name).map(|class| class.priority);
        match priority(earlier).cmp(&priority(class)) {
            _ if earlier == class => Ok(class.to_owned()),
            std::cmp::Ordering::Less => Ok(earlier.clone()),
            std::cmp::Ordering::Greater => Ok(class.to_owned()),
            std::cmp::Ordering::Equal => Err(item.refused(Reason::Misplaced(format!(
                "classtype:{class} and classtype:{earlier} are of one priority: a rule names one class"
            )))),
        }
    }

    /// The keywords of identity and description; whether `name` is one.
    fn meta(&mut self, item: &Item<'_>, name: &str, value: Option<&str>) -> Result<bool, Refused> {
        let malformed = |why: String| item.refused(Reason::Malformed(why));
        let unread = |error: Error| item.refused(Reason::from(error));
        let number = |text: &str| -> Result<u32, Refused> {
            text.parse::<u32>()
                .ok()
                .filter(|_| text.bytes().all(|byte| byte.is_ascii_digit()))
                .ok_or_else(|| malformed(format!("{name}:{text} is no number of 32 bits")))
        };
        match name {
            "msg" => {
                self.once(item, "msg")?;
                let bytes = unquoted(Self::needed(item, value)?, false).map_err(unread)?;
                // Unquoted from text, the bytes are UTF-8 already.
                self.rule.message = Some(String::from_utf8_lossy(&bytes).into_owned());
            }
            "sid" => {
                self.once(item, "sid")?;
                let sid = number(Self::needed(item, value)?)?;
                if sid == 0 {
                    return Err(malformed("sid:0: a rule's sid is at least 1".to_owned()));
                }
                self.rule.sid = sid;
            }
            "rev" => {
                self.once(item, "rev")?;
                self.rule.rev = number(Self::needed(item, value)?)?;
            }
            "gid" => {
                let gid = number(Self::needed(item, value)?)?;
                let earlier = self.named.contains(&"gid").then_some(self.rule.gid);
                self.named.push("gid");
                self.rule.gid = again(item, earlier, gid)?;
            }
            "priority" => {
                let text = Self::needed(item, value)?;
                let priority = number(text)?;
                let priority = u8::try_from(priority)
                    .ok()
                    .filter(|priority| *priority > 0)
                    .ok_or_else(|| malformed(format!("priority:{text} is not from 1 to 255")))?;
                // Named twice, the higher priority, the lower number, as
                // Suricata 8.0.9 takes it ("duplicate priority keyword.
                // Using highest priority in the rule").
                self.rule.priority = Some(
                    self.rule
                        .priority
                        .map_or(priority, |earlier| earlier.min(priority)),
                );
            }
            "classtype" => {
                let class = Self::needed(item, value)?;
                if !self.context.classifications.classes.contains_key(class) {
                    return Err(malformed(format!(
                        "classtype:{class} is no class of classification.config"
                    )));
                }
                self.rule.classtype = Some(self.class(item, class)?);
            }
            "reference" => {
                let text = Self::needed(item, value)?;
                let (system, identifier) = text
                    .split_once(',')
                    .map(|(system, identifier)| (system.trim(), identifier.trim()))
                    .filter(|(system, identifier)| !system.is_empty() && !identifier.is_empty())
                    .ok_or_else(|| {
                        malformed(format!(
                            "reference:{text}: a system, a comma, an identifier"
                        ))
                    })?;
                self.rule.references.push(Reference {
                    system: system.to_ascii_lowercase(),
                    identifier: identifier.to_owned(),
                });
            }
            "metadata" => {
                for pair in Self::needed(item, value)?.split(',') {
                    let (key, value) = pair.trim().split_once(' ').ok_or_else(|| {
                        malformed(format!("metadata: {:?} is no key and value", pair.trim()))
                    })?;
                    self.rule
                        .metadata
                        .push((key.to_owned(), value.trim().to_owned()));
                }
            }
            "target" => {
                let target = Target::read(Self::needed(item, value)?).map_err(unread)?;
                self.rule.target = Some(again(item, self.rule.target, target)?);
            }
            "noalert" => {
                Self::bare(item, value)?;
                self.rule.alerts = false;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// The matches of a buffer; whether `name` is one.
    fn payload(
        &mut self,
        item: &Item<'_>,
        name: &str,
        value: Option<&str>,
    ) -> Result<bool, Refused> {
        let unread = |error: Error| item.refused(Reason::from(error));
        let matched = match name {
            "content" => {
                let mut content = Content::read(Self::needed(item, value)?).map_err(unread)?;
                let index = self.current();
                // Suricata 8.0.9 looks for a certificate's serial in upper
                // case and for a hash or a fingerprint in lower, and
                // changes the content's case to theirs (the comparison
                // lab; the documentation is silent).
                match self.rule.inspections[index].buffer {
                    Buffer::TlsCertSerial => content.pattern.make_ascii_uppercase(),
                    Buffer::Ja3Hash | Buffer::Ja3sHash | Buffer::TlsCertFingerprint => {
                        content.pattern.make_ascii_lowercase();
                    }
                    _ => {}
                }
                self.push(Match::Content(content));
                let index = self.current();
                self.last = Some((index, self.rule.inspections[index].matches.len() - 1));
                return Ok(true);
            }
            "pcre" => {
                let (pcre, flagged) = Pcre::read(Self::needed(item, value)?).map_err(unread)?;
                if let Some(buffer) = flagged {
                    let index = match self.open {
                        Some(open) if self.rule.inspections[open].buffer == buffer => open,
                        Some(_) => {
                            return Err(item.refused(Reason::Misplaced(format!(
                                "the pcre's flag names {buffer}, the sticky buffer open is another"
                            ))));
                        }
                        None => self.inspection(buffer),
                    };
                    self.rule.inspections[index].matches.push(Match::Pcre(pcre));
                    return Ok(true);
                }
                Match::Pcre(pcre)
            }
            "bsize" => {
                if self.open.is_none() {
                    return Err(item.refused(Reason::Misplaced(
                        "bsize follows a sticky buffer".to_owned(),
                    )));
                }
                Match::Size(Comparison::read(Self::needed(item, value)?, 64).map_err(unread)?)
            }
            "isdataat" => Match::DataAt(DataAt::read(Self::needed(item, value)?).map_err(unread)?),
            "byte_test" => {
                Match::ByteTest(ByteTest::read(Self::needed(item, value)?).map_err(unread)?)
            }
            "byte_jump" => {
                Match::ByteJump(ByteJump::read(Self::needed(item, value)?).map_err(unread)?)
            }
            "byte_extract" => {
                Match::ByteExtract(ByteExtract::read(Self::needed(item, value)?).map_err(unread)?)
            }
            "byte_math" => {
                Match::ByteMath(ByteMath::read(Self::needed(item, value)?).map_err(unread)?)
            }
            "base64_decode" => {
                self.decoded = true;
                Match::Base64Decode(Base64Decode::read(value.unwrap_or_default()).map_err(unread)?)
            }
            "asn1" => Match::Asn1(Asn1::read(Self::needed(item, value)?).map_err(unread)?),
            _ => return Ok(false),
        };
        self.track(item, &matched)?;
        self.push(matched);
        Ok(true)
    }

    /// The variable `name` a value names held to those a `byte_extract`
    /// or a `byte_math` defined before it in the rule, in any buffer, as
    /// Suricata 8.0.9 holds it ("unknown `byte_` keyword var seen in
    /// within", "Unknown `byte_extract` var seen in `byte_test`": the
    /// comparison lab; the documentation is silent).
    fn known(&self, item: &Item<'_>, name: &str) -> Result<(), Refused> {
        if self.defined.iter().any(|defined| defined == name) {
            return Ok(());
        }
        Err(item.refused(Reason::Misplaced(format!(
            "{name} is no variable a byte_extract or a byte_math defines before it"
        ))))
    }

    /// The variables `matched` names held known, then the one it
    /// defines added.
    fn track(&mut self, item: &Item<'_>, matched: &Match) -> Result<(), Refused> {
        let (used, defines) = variables(matched);
        for operand in used {
            if let Operand::Variable(name) = operand {
                self.known(item, name)?;
            }
        }
        if let Some(name) = defines {
            self.defined.push(name.clone());
        }
        Ok(())
    }

    /// A modifier of the last content; whether `name` is one.
    fn modifier(
        &mut self,
        item: &Item<'_>,
        name: &str,
        value: Option<&str>,
    ) -> Result<bool, Refused> {
        if ![
            "nocase",
            "rawbytes",
            "startswith",
            "endswith",
            "offset",
            "depth",
            "distance",
            "within",
            "fast_pattern",
        ]
        .contains(&name)
        {
            return Ok(false);
        }
        if name == "fast_pattern" {
            self.once(item, "fast_pattern")?;
        }
        let twice = || {
            item.refused(Reason::Misplaced(format!(
                "{name} is named once for a content"
            )))
        };
        let content = self.last_content(item)?;
        let flag = match name {
            "nocase" => Some(&mut content.nocase),
            "rawbytes" => Some(&mut content.rawbytes),
            "startswith" => Some(&mut content.startswith),
            "endswith" => Some(&mut content.endswith),
            _ => None,
        };
        if let Some(flag) = flag {
            Self::bare(item, value)?;
            if *flag {
                return Err(twice());
            }
            *flag = true;
            return Ok(true);
        }
        if name == "fast_pattern" {
            content.fast_pattern = Some(
                Chosen::read(value, content.pattern.len())
                    .map_err(|error| item.refused(Reason::from(error)))?,
            );
            return Ok(true);
        }
        let operand = Operand::read(Self::needed(item, value)?)
            .map_err(|error| item.refused(Reason::from(error)))?;
        if name != "distance" && operand.number().is_some_and(|number| number < 0) {
            return Err(item.refused(Reason::Malformed(format!("{name} is not negative"))));
        }
        let slot = match name {
            "offset" => &mut content.offset,
            "depth" => &mut content.depth,
            "distance" => &mut content.distance,
            _ => &mut content.within,
        };
        if slot.is_some() {
            return Err(twice());
        }
        let named = match &operand {
            Operand::Variable(name) => Some(name.clone()),
            Operand::Number(_) => None,
        };
        *slot = Some(operand);
        if let Some(name) = named {
            self.known(item, &name)?;
        }
        Ok(true)
    }

    /// The keywords of flow, state and frequency.
    fn state(&mut self, item: &Item<'_>, name: &str, value: Option<&str>) -> Result<(), Refused> {
        let unread = |error: Error| item.refused(Reason::from(error));
        let condition = match name {
            "flow" => {
                self.once(item, "flow")?;
                Condition::Flow(Flow::read(Self::needed(item, value)?).map_err(unread)?)
            }
            "flowbits" => {
                let flowbits = Flowbits::read(Self::needed(item, value)?).map_err(unread)?;
                if flowbits.is_noalert() {
                    self.rule.alerts = false;
                    return Ok(());
                }
                Condition::Flowbits(flowbits)
            }
            "xbits" => Condition::Xbits(Xbits::read(Self::needed(item, value)?).map_err(unread)?),
            "flowint" => {
                Condition::Flowint(Flowint::read(Self::needed(item, value)?).map_err(unread)?)
            }
            "stream_size" => {
                Condition::StreamSize(StreamSize::read(Self::needed(item, value)?).map_err(unread)?)
            }
            "app-layer-protocol" => {
                let protocol =
                    AppLayerProtocol::read(Self::needed(item, value)?).map_err(unread)?;
                if let Some(before) = setter(&self.rule) {
                    return Err(item.refused(Reason::Misplaced(format!(
                        "app-layer-protocol follows {before}, which sets the rule's application protocol: it comes before"
                    ))));
                }
                Condition::AppLayerProtocol(protocol)
            }
            "app-layer-event" => {
                let event = AppLayerEvent::read(Self::needed(item, value)?).map_err(unread)?;
                // The pinned set names HTTP's parser events alone (the
                // census), whose layer the comparison lab observed; another
                // protocol's are outside the carried set.
                if matches!(&event, AppLayerEvent::Parser { protocol, .. } if protocol != "http") {
                    return Err(item.refused(Reason::Uncarried));
                }
                Condition::AppLayerEvent(event)
            }
            "flags" | "tcp.flags" => {
                Condition::TcpFlags(TcpFlags::read(Self::needed(item, value)?).map_err(unread)?)
            }
            "ip_proto" => {
                Condition::IpProtocol(IpProtocol::read(Self::needed(item, value)?).map_err(unread)?)
            }
            "threshold" => {
                let threshold = Threshold::read(Self::needed(item, value)?).map_err(unread)?;
                self.rule.threshold = Some(again(item, self.rule.threshold, threshold)?);
                return Ok(());
            }
            "detection_filter" => {
                self.once(item, "detection_filter")?;
                self.rule.detection_filter =
                    Some(DetectionFilter::read(Self::needed(item, value)?).map_err(unread)?);
                return Ok(());
            }
            "tag" => {
                let tag = Tag::read(Self::needed(item, value)?).map_err(unread)?;
                self.rule.tag = Some(again(item, self.rule.tag, tag)?);
                return Ok(());
            }
            _ => return Err(item.refused(Reason::Uncarried)),
        };
        self.rule.conditions.push(condition);
        Ok(())
    }

    /// What Suricata refuses at load once every option is read: each
    /// content's conflicting modifiers, a size its buffer's `bsize` rules
    /// out, two fast patterns.
    fn finish(mut self, end: usize) -> Result<Rule, Refused> {
        if !self.named.contains(&"sid") {
            return Err(Refused {
                at: end,
                subject: Subject::Keyword("sid".to_owned()),
                reason: Reason::Missing("every rule names its sid".to_owned()),
            });
        }
        let refused = |(keyword, why): (&str, String)| Refused {
            at: end,
            subject: Subject::Keyword(keyword.to_owned()),
            reason: Reason::Misplaced(why),
        };
        // The normal form writes `base64_data`'s inspection last, after
        // every `base64_decode` and with no buffer after it, as Suricata
        // 8.0.9 holds a rule to (`base64_data_follows_its_decode`), so that
        // the rule written reads back as itself; no fast pattern is of it.
        let (decoded, others): (Vec<Inspection>, Vec<Inspection>) =
            std::mem::take(&mut self.rule.inspections)
                .into_iter()
                .partition(|inspection| inspection.buffer == Buffer::Base64Data);
        self.rule.inspections = others.into_iter().chain(decoded).collect();
        sides(&self.rule).map_err(refused)?;
        written_in_order(&self.rule).map_err(refused)?;
        layers(&self.rule).map_err(refused)?;
        for inspection in &self.rule.inspections {
            check(inspection).map_err(refused)?;
        }
        self.rule.fast_pattern = fast_pattern::chosen(&self.rule.inspections);
        Ok(self.rule)
    }
}

/// A keyword Suricata 8.0.9 takes again where it is the same, `then`: a
/// rule of the pinned set names its `threshold` twice alike, another its
/// `target`, and Suricata loads both, as it loads `tag`, `classtype` and
/// `priority` named twice alike (the comparison lab); named again
/// otherwise, refused.
fn again<T: PartialEq>(item: &Item<'_>, earlier: Option<T>, then: T) -> Result<T, Refused> {
    match earlier {
        Some(earlier) if earlier != then => Err(item.refused(Reason::Misplaced(format!(
            "{} is named once in a rule, or again alike",
            item.name.to_ascii_lowercase()
        )))),
        _ => Ok(then),
    }
}

/// A rule's buffers held to one side of a transaction, as Suricata 8.0.9
/// holds them ("mixes keywords with conflicting directions"), and the raw
/// header to a rule that names its flow's direction ("`http_raw_header`
/// signature without a flow direction"): the comparison lab, the
/// documentation silent.
fn sides(rule: &Rule) -> Result<(), (&'static str, String)> {
    let named = |side: Side| {
        rule.inspections
            .iter()
            .find(|inspection| inspection.buffer.side() == side)
            .map(|inspection| inspection.buffer)
    };
    // `urilen` is the request's too: Suricata 8.0.9 refuses it with a
    // buffer of the response (the comparison lab).
    let urilen = rule
        .conditions
        .iter()
        .any(|condition| matches!(condition, Condition::Test(Test::UriLength { .. })));
    let request = named(Side::Request)
        .map(Buffer::word)
        .or_else(|| urilen.then_some("urilen"));
    if let (Some(request), Some(response)) = (request, named(Side::Response)) {
        return Err((
            response.word(),
            format!(
                "{response} is the response's and {request} the request's: one rule inspects one side"
            ),
        ));
    }
    let directed = rule
        .conditions
        .iter()
        .any(|condition| matches!(condition, Condition::Flow(flow) if flow.direction.is_some()));
    if !directed
        && rule
            .inspections
            .iter()
            .any(|inspection| inspection.buffer == Buffer::HttpHeaderRaw)
    {
        return Err((
            Buffer::HttpHeaderRaw.word(),
            "http.header.raw is the request's or the response's as the rule's flow says: flow:to_server or flow:to_client".to_owned(),
        ));
    }
    Ok(())
}

/// The variables a match names and the one it defines.
fn variables(matched: &Match) -> (Vec<&Operand>, Option<&String>) {
    match matched {
        Match::Content(content) => (
            [
                &content.offset,
                &content.depth,
                &content.distance,
                &content.within,
            ]
            .into_iter()
            .flatten()
            .collect(),
            None,
        ),
        Match::ByteTest(test) => (vec![&test.bytes, &test.value, &test.offset], None),
        Match::ByteJump(jump) => (vec![&jump.bytes, &jump.offset], None),
        Match::ByteMath(math) => (vec![&math.bytes, &math.rvalue], Some(&math.result)),
        Match::ByteExtract(extract) => (Vec::new(), Some(&extract.name)),
        Match::DataAt(at) => (vec![&at.position], None),
        _ => (Vec::new(), None),
    }
}

/// Every variable defined before its use in the order the normal form
/// writes a rule -- each inspection's matches together, the inspections in
/// the order they were opened -- so that the rule written reads back:
/// Suricata 8.0.9 loads a variable defined in a buffer opened after the
/// one that uses it (a variable of the rule, read in the rule's order),
/// which the normal form would write after its use (REQ-IDS-5's
/// exceptions).
fn written_in_order(rule: &Rule) -> Result<(), (&'static str, String)> {
    let mut known: Vec<&String> = Vec::new();
    for matched in rule
        .inspections
        .iter()
        .flat_map(|inspection| &inspection.matches)
    {
        let (used, defines) = variables(matched);
        for operand in used {
            if let Operand::Variable(name) = operand
                && !known.contains(&name)
            {
                return Err((
                    "byte_extract",
                    format!(
                        "{name} is defined in a buffer opened after the one that uses it: the rule written in its normal form would use it first"
                    ),
                ));
            }
        }
        known.extend(defines);
    }
    Ok(())
}

/// Protocols written for a refusal: `a or b`.
fn either(protocols: &[Protocol]) -> String {
    protocols
        .iter()
        .map(|protocol| protocol.word())
        .collect::<Vec<_>>()
        .join(" or ")
}

/// The buffers and the keywords that hold a rule to a layer, each by its
/// word: the buffers in their order, then the conditions in theirs.
fn holders(rule: &Rule) -> Vec<(&'static str, Layer)> {
    let buffers = rule
        .inspections
        .iter()
        .map(|inspection| (inspection.buffer.word(), inspection.buffer.layer()));
    let conditions = rule
        .conditions
        .iter()
        .filter_map(|condition| match condition {
            Condition::Test(test) => Some((test.keyword(), test.layer())),
            Condition::TcpFlags(_) => Some(("flags", Layer::Packet)),
            Condition::IpProtocol(_) => Some(("ip_proto", Layer::Packet)),
            Condition::AppLayerEvent(AppLayerEvent::Parser { .. }) => {
                Some(("app-layer-event", Layer::Transaction(&[Protocol::Http1])))
            }
            _ => None,
        });
    buffers.chain(conditions).collect()
}

/// The buffer or the keyword read so far that sets the rule's application
/// protocol, after which Suricata 8.0.9 refuses an `app-layer-protocol`
/// (the comparison lab: before it, it loads): each of one application
/// protocol's but `file.data`, `filesize` and JA3's, which Suricata takes
/// for more than one protocol of its own.
fn setter(rule: &Rule) -> Option<&'static str> {
    holders(rule)
        .into_iter()
        .find(|(word, layer)| {
            matches!(layer, Layer::Transaction(_))
                && !matches!(
                    *word,
                    "file.data" | "filesize" | "ja3.hash" | "ja3.string" | "ja3s.hash"
                )
        })
        .map(|(word, _)| word)
}

/// A rule's buffers and keywords held to their layers as Suricata 8.0.9
/// holds them (the comparison lab; the documentation names each one's
/// protocol, not the refusal): one application protocol, the header's
/// where it names one ("can't set rule app proto", "cannot be used with
/// protocol", "doesn't support file matching"); a packet's buffer or
/// keyword with no flow's ("combines packet specific matches ... with
/// stream / state matching"), never under `tcp-stream`; no flow's under
/// `tcp-pkt`.
fn layers(rule: &Rule) -> Result<(), (&'static str, String)> {
    let header = rule.protocol;
    headers(rule)?;
    let mut held: Option<(Vec<Protocol>, String)> = header
        .admits()
        .map(|admitted| (admitted.to_vec(), format!("the header's {header}")));
    let (mut packet, mut flow): (Option<&str>, Option<&str>) = (None, None);
    for (word, layer) in holders(rule) {
        let refused = |why: String| Err((word, why));
        match layer {
            Layer::Any => continue,
            Layer::Packet => {
                if let Some(other) = flow {
                    return refused(format!(
                        "{word} is a packet's and {other} a flow's: one rule inspects one layer"
                    ));
                }
                if header == Protocol::TcpStream {
                    return refused(format!(
                        "{word} is a packet's and tcp-stream the reassembled stream"
                    ));
                }
                packet = Some(word);
                continue;
            }
            Layer::Flow | Layer::Transaction(_) => {}
        }
        if let Some(other) = packet {
            return refused(format!(
                "{other} is a packet's and {word} a flow's: one rule inspects one layer"
            ));
        }
        if header == Protocol::TcpPacket {
            return refused(format!("{word} is a flow's and tcp-pkt a packet's alone"));
        }
        flow = Some(word);
        let Layer::Transaction(protocols) = layer else {
            continue;
        };
        let kept: Vec<Protocol> = match &held {
            Some((before, by)) => {
                let kept: Vec<Protocol> = before
                    .iter()
                    .copied()
                    .filter(|protocol| protocols.contains(protocol))
                    .collect();
                if kept.is_empty() {
                    return refused(format!(
                        "{word} inspects {}, where {by} holds the rule to {}: one rule inspects one application protocol",
                        either(protocols),
                        either(before)
                    ));
                }
                kept
            }
            None => protocols.to_vec(),
        };
        held = Some((kept, word.to_owned()));
    }
    Ok(())
}

/// What a rule's header allows of its buffers and keywords, and the
/// keywords named again that conflict, as Suricata 8.0.9 holds them (the
/// comparison lab): ICMP's headers under `icmp` or `ip`, the rule's
/// `ip_proto`s as [`ip_protocols`] holds them, `app-layer-protocol` under
/// no application protocol and once, and HTTP's parser events over no
/// `udp` or `icmp`.
fn headers(rule: &Rule) -> Result<(), (&'static str, String)> {
    let header = rule.protocol;
    let application = !matches!(
        header,
        Protocol::Ip
            | Protocol::Tcp
            | Protocol::TcpPacket
            | Protocol::TcpStream
            | Protocol::Udp
            | Protocol::Icmp
    );
    for buffer in rule.inspections.iter().map(|inspection| inspection.buffer) {
        if matches!(buffer, Buffer::Icmpv4Header | Buffer::Icmpv6Header)
            && !matches!(header, Protocol::Ip | Protocol::Icmp)
        {
            return Err((
                buffer.word(),
                format!(
                    "{buffer} is ICMP's header: the rule's protocol is icmp or ip, not {header}"
                ),
            ));
        }
    }
    ip_protocols(rule)?;
    let named: Vec<&AppLayerProtocol> = rule
        .conditions
        .iter()
        .filter_map(|condition| match condition {
            Condition::AppLayerProtocol(protocol) => Some(protocol),
            _ => None,
        })
        .collect();
    if application && !named.is_empty() {
        return Err((
            "app-layer-protocol",
            format!(
                "app-layer-protocol compares the flow's protocol: the rule's protocol is one of the network or the transport, not {header}"
            ),
        ));
    }
    // Suricata 8.0.9 refuses a positive one with a negated one and two
    // positive ones of a mode ("conflicting app-layer-protocol rules");
    // the pinned set names one at the most, and a second is refused
    // (REQ-IDS-5's exceptions).
    if named.len() > 1 {
        return Err((
            "app-layer-protocol",
            "app-layer-protocol is named once in a rule".to_owned(),
        ));
    }
    let event = rule.conditions.iter().any(|condition| {
        matches!(
            condition,
            Condition::AppLayerEvent(AppLayerEvent::Parser { .. })
        )
    });
    if event && matches!(header, Protocol::Udp | Protocol::Icmp) {
        return Err((
            "app-layer-event",
            format!("app-layer-event names HTTP/1's events, which are over TCP, not {header}"),
        ));
    }
    Ok(())
}

/// The rule's `ip_proto`s held as Suricata 8.0.9 holds them (the
/// comparison lab): under `ip` alone, an equal one alone ("can't use a eq
/// ipproto without any operators attached to them in the same sig"), and
/// none equal to another protocol than an ICMP header's.
fn ip_protocols(rule: &Rule) -> Result<(), (&'static str, String)> {
    let header = rule.protocol;
    let protocols: Vec<&IpProtocol> = rule
        .conditions
        .iter()
        .filter_map(|condition| match condition {
            Condition::IpProtocol(protocol) => Some(protocol),
            _ => None,
        })
        .collect();
    if !protocols.is_empty() && header != Protocol::Ip {
        return Err((
            "ip_proto",
            format!("ip_proto is the IP header's: the rule's protocol is ip, not {header}"),
        ));
    }
    // An equal ip_proto of another protocol than an ICMP header's: Suricata
    // 8.0.9 refuses it before the header and loads it after (the
    // comparison lab); refused in both orders, as the normal form writes
    // the conditions first (REQ-IDS-5's exceptions).
    for buffer in rule.inspections.iter().map(|inspection| inspection.buffer) {
        let icmp = match buffer {
            Buffer::Icmpv4Header => 1,
            Buffer::Icmpv6Header => 58,
            _ => continue,
        };
        if protocols
            .iter()
            .any(|protocol| protocol.matching == ProtocolMatch::Is && protocol.number != icmp)
        {
            return Err((
                buffer.word(),
                format!("{buffer} is ICMP's header and the rule's ip_proto another protocol's"),
            ));
        }
    }
    if protocols.len() > 1
        && protocols
            .iter()
            .any(|protocol| protocol.matching == ProtocolMatch::Is)
    {
        return Err((
            "ip_proto",
            "an ip_proto that is one protocol is the rule's one ip_proto".to_owned(),
        ));
    }
    Ok(())
}

/// The size of a buffer `bsize` holds a content before it to: a content
/// longer than it is refused (the comparison lab: Suricata 8.0.9 refuses
/// a content longer than the value of `bsize:N`, `bsize:<N` and
/// `bsize:1<>N`, and loads one of N bytes under each, and one of N + 1
/// under `bsize:<=N`).
const fn largest(comparison: Comparison) -> Option<u64> {
    match comparison {
        Comparison::Equal(size) | Comparison::Less(size) | Comparison::Between(_, size) => {
            Some(size)
        }
        Comparison::LessOrEqual(size) => Some(size.saturating_add(1)),
        _ => None,
    }
}

/// The length a buffer's every content has, where it holds a hash's or a
/// fingerprint's text: Suricata 8.0.9 refuses another ("Invalid length for
/// md5-like keyword", "Invalid length of the specified fingerprint").
const fn hashed(buffer: Buffer) -> Option<usize> {
    match buffer {
        Buffer::Ja3Hash | Buffer::Ja3sHash => Some(32),
        Buffer::TlsCertFingerprint => Some(59),
        _ => None,
    }
}

/// An inspection's contents held to Suricata's load-time refusals: a
/// content's absolute and relative modifiers never mixed, `startswith`
/// with neither, `fast_pattern:only` on no negated or placed content, no
/// `depth` or `within` shorter than its content, a hash's text of its
/// length, and no content longer than a `bsize` after it allows: Suricata
/// 8 holds a `bsize` to the contents named before it only (the pinned
/// set's sid 2068345 names a longer content after its `bsize` and loads).
fn check(inspection: &Inspection) -> Result<(), (&'static str, String)> {
    for (place, matched) in inspection.matches.iter().enumerate() {
        if let Match::Size(comparison) = matched
            && let Some(most) = largest(*comparison)
        {
            sized(inspection, &inspection.matches[..place], most)?;
        }
        let Match::Content(content) = matched else {
            continue;
        };
        let absolute = content.offset.is_some() || content.depth.is_some();
        let pattern = String::from_utf8_lossy(&content.pattern);
        if content.rawbytes && inspection.buffer != Buffer::Payload {
            return Err((
                "rawbytes",
                format!(
                    "content {pattern:?}: rawbytes is for the payload's content, not {}'s",
                    inspection.buffer
                ),
            ));
        }
        if absolute && content.is_relative() {
            return Err((
                "distance",
                format!("content {pattern:?} mixes offset or depth with distance or within"),
            ));
        }
        if content.startswith && (absolute || content.is_relative()) {
            return Err((
                "startswith",
                format!(
                    "content {pattern:?}: startswith takes no offset, depth, distance or within"
                ),
            ));
        }
        if content.fast_pattern == Some(Chosen::Only)
            && (content.negated || absolute || content.is_relative())
        {
            return Err((
                "fast_pattern",
                format!(
                    "content {pattern:?}: fast_pattern:only is for a content that is neither negated nor placed"
                ),
            ));
        }
        let length = i64::try_from(content.pattern.len()).unwrap_or(i64::MAX);
        for (keyword, bound) in [("depth", &content.depth), ("within", &content.within)] {
            if let Some(bound) = bound.as_ref().and_then(Operand::number)
                && bound < length
            {
                return Err((
                    keyword,
                    format!(
                        "content {pattern:?}: {keyword}:{bound} is shorter than its {length} bytes"
                    ),
                ));
            }
        }
        if inspection.buffer == Buffer::TlsCertSerial && !content.pattern.contains(&b':') {
            return Err((
                "content",
                format!(
                    "content {pattern:?}: tls.cert_serial holds a serial's bytes between colons"
                ),
            ));
        }
        if let Some(wanted) = hashed(inspection.buffer)
            && content.pattern.len() != wanted
        {
            return Err((
                "content",
                format!(
                    "content {pattern:?}: {} holds a text of {wanted} characters",
                    inspection.buffer
                ),
            ));
        }
    }
    Ok(())
}

/// No content of `earlier` that needs more of the buffer than `most`,
/// the size a `bsize` of `inspection` holds it to, as Suricata 8.0.9
/// counts what a content needs (the comparison lab: "required content
/// length 8 exceeds bsize value"): a content placed absolutely its offset
/// and its length; one placed relative to the content before, what that
/// one needs, its distance and its length; a negated content placed
/// relative to another needs nothing, and a negated one is never what a
/// content after it is placed relative to. A variable's place counts as
/// nought.
fn sized(
    inspection: &Inspection,
    earlier: &[Match],
    most: u64,
) -> Result<(), (&'static str, String)> {
    let number =
        |operand: &Option<Operand>| operand.as_ref().and_then(Operand::number).unwrap_or(0);
    let mut end: i64 = 0;
    for matched in earlier {
        let Match::Content(content) = matched else {
            continue;
        };
        let length = i64::try_from(content.pattern.len()).unwrap_or(i64::MAX);
        let relative = content.is_relative();
        let needs = if relative {
            end.saturating_add(number(&content.distance))
                .saturating_add(length)
        } else {
            number(&content.offset).saturating_add(length)
        };
        if !content.negated {
            end = needs;
        }
        if content.negated && relative {
            continue;
        }
        if u64::try_from(needs).unwrap_or(0) > most {
            return Err((
                "bsize",
                format!(
                    "content {:?} needs {needs} bytes of {}, and bsize allows {most}",
                    String::from_utf8_lossy(&content.pattern),
                    inspection.buffer
                ),
            ));
        }
    }
    Ok(())
}

impl Rule {
    /// The rule one line of `text` holds -- its options' places counted
    /// from `text`'s start -- read against `context`.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] of the whole rule: its first part outside the carried
    /// set or the rule language, with the rule's sid where its text holds
    /// one that reads.
    pub fn read(text: &str, context: &Context) -> Result<Self, Refusal> {
        let lines = Lines::of(text);
        let found = scan::rules(text);
        match found.as_slice() {
            [rule] => read_one(rule, context)
                .map(|(rule, _)| rule)
                .map_err(|(refused, sid)| refused.of(sid, &lines)),
            _ => Err(Refusal {
                sid: None,
                at: lines.location(0),
                subject: Subject::Text,
                reason: Reason::Malformed(format!(
                    "a rule is one rule's text, and this holds {}",
                    found.len()
                )),
            }),
        }
    }
}

/// One rule of a file read with the byte its `sid` begins at, or its
/// refusal with the sid it names.
pub(crate) fn read_one(
    text: &scan::Text,
    context: &Context,
) -> Result<(Rule, usize), (Refused, Option<u32>)> {
    let cut = scan::cut(text).map_err(|refused| (refused, None))?;
    // The sid read on its own, for a refusal; a rule read names it, the
    // rule's start standing in for none.
    let named = cut
        .options
        .iter()
        .find(|item| item.name.eq_ignore_ascii_case("sid"));
    let sid = named
        .and_then(|item| item.value)
        .and_then(|value| value.text.parse().ok());
    let sid_at = named.map_or(text.start(), |item| item.at);
    let with_sid = |refused| (refused, sid);
    let [
        action,
        protocol,
        source,
        source_ports,
        direction,
        destination,
        destination_ports,
    ] = cut.header[..]
    else {
        return Err(with_sid(header_refused(
            text.start(),
            Reason::Malformed(format!(
                "a header is seven words -- action, protocol, source, its ports, direction, destination, its ports -- and this has {}",
                cut.header.len()
            )),
        )));
    };
    let action = match action.text.to_ascii_lowercase().as_str() {
        "alert" => Action::Alert,
        other => {
            return Err(with_sid(Refused {
                at: action.at,
                subject: Subject::Action(other.to_owned()),
                reason: Reason::Uncarried,
            }));
        }
    };
    let word = protocol.text.to_ascii_lowercase();
    let protocol = Protocol::named(&word).ok_or_else(|| {
        with_sid(Refused {
            at: protocol.at,
            subject: Subject::Protocol(word.clone()),
            reason: Reason::Uncarried,
        })
    })?;
    let variables = &context.variables;
    let rule = Rule {
        action,
        protocol,
        source: header_set(&source, |text| Addresses::read(text, variables)).map_err(with_sid)?,
        source_ports: header_set(&source_ports, |text| Ports::read(text, variables))
            .map_err(with_sid)?,
        direction: Direction::named(direction.text).ok_or_else(|| {
            with_sid(header_refused(
                direction.at,
                Reason::Malformed(format!(
                    "{} is no direction of the carried set: -> or <>",
                    direction.text
                )),
            ))
        })?,
        destination: header_set(&destination, |text| Addresses::read(text, variables))
            .map_err(with_sid)?,
        destination_ports: header_set(&destination_ports, |text| Ports::read(text, variables))
            .map_err(with_sid)?,
        gid: 1,
        sid: 0,
        rev: 0,
        message: None,
        classtype: None,
        priority: None,
        references: Vec::new(),
        metadata: Vec::new(),
        target: None,
        alerts: true,
        conditions: Vec::new(),
        inspections: Vec::new(),
        threshold: None,
        detection_filter: None,
        tag: None,
        fast_pattern: None,
    };
    let mut reader = Reader {
        context,
        rule,
        named: Vec::new(),
        open: None,
        last: None,
        defined: Vec::new(),
        decoded: false,
    };
    for item in &cut.options {
        reader.option(item).map_err(with_sid)?;
    }
    reader
        .finish(text.at(text.text.trim_end().len() - 1))
        .map(|rule| (rule, sid_at))
        .map_err(with_sid)
}

/// A message written in quotes, its `"`, `;` and `\` escaped.
fn message(text: &str) -> String {
    let mut out = String::from("\"");
    for character in text.chars() {
        if matches!(character, '"' | ';' | '\\') {
            out.push('\\');
        }
        out.push(character);
    }
    out.push('"');
    out
}

impl fmt::Display for Rule {
    /// The rule in the rule language, in its one spelling: the header,
    /// then `msg`, the conditions, each inspection -- its buffer, its
    /// transforms, its matches -- then frequency, `noalert`, `target`,
    /// class, references, metadata and the identity.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let action = match self.action {
            Action::Alert => "alert",
        };
        let (protocol, direction) = (self.protocol, self.direction);
        let source = format!("{} {}", self.source, self.source_ports);
        let destination = format!("{} {}", self.destination, self.destination_ports);
        let header = format!("{action} {protocol} {source} {direction} {destination} (");
        formatter.write_str(&header)?;
        if let Some(text) = &self.message {
            write!(formatter, "msg:{}; ", message(text))?;
        }
        for condition in &self.conditions {
            write!(formatter, "{condition} ")?;
        }
        for inspection in &self.inspections {
            write!(formatter, "{}; ", inspection.buffer)?;
            for transform in &inspection.transforms {
                write!(formatter, "{transform}; ")?;
            }
            for matched in &inspection.matches {
                write!(formatter, "{matched} ")?;
            }
        }
        if let Some(threshold) = &self.threshold {
            write!(formatter, "threshold:{threshold}; ")?;
        }
        if let Some(filter) = &self.detection_filter {
            write!(formatter, "detection_filter:{filter}; ")?;
        }
        if let Some(tag) = &self.tag {
            write!(formatter, "tag:{tag}; ")?;
        }
        if !self.alerts {
            formatter.write_str("noalert; ")?;
        }
        if let Some(target) = &self.target {
            write!(formatter, "target:{target}; ")?;
        }
        if let Some(class) = &self.classtype {
            write!(formatter, "classtype:{class}; ")?;
        }
        if let Some(priority) = self.priority {
            write!(formatter, "priority:{priority}; ")?;
        }
        for reference in &self.references {
            let Reference { system, identifier } = reference;
            write!(formatter, "reference:{system},{identifier}; ")?;
        }
        if !self.metadata.is_empty() {
            let pairs: Vec<String> = self
                .metadata
                .iter()
                .map(|(key, value)| format!("{key} {value}"))
                .collect();
            write!(formatter, "metadata:{}; ", pairs.join(", "))?;
        }
        write!(
            formatter,
            "gid:{}; sid:{}; rev:{};)",
            self.gid, self.sid, self.rev
        )
    }
}
