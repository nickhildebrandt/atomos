// SPDX-License-Identifier: Apache-2.0

//! An IPP message as RFC 8010 section 3 encodes it: the version, the
//! operation or status code and the request's number, the attribute groups
//! each opened by its delimiter tag, the end of the attributes, and the
//! document after them -- read from bytes and written to them.
//!
//! What a printer or a client sends is untrusted, and the reader is held
//! to bounds of its own: the attributes four MiB at most, 65,536 values in
//! all, collections nested eight deep, a name or a value of 32,767 bytes at
//! most (the encoding's signed short). Every value is read by its type and
//! held to it: an integer, an enum and a range of their lengths, a boolean
//! of 0 or 1, a date and time of RFC 2579's fields in their ranges, a
//! keyword, URI, charset, language or media type of printable ASCII, a
//! text or name of UTF-8 -- where it is none, the message is refused, not
//! read in part. A value of a tag IPP reserves for a later type is kept as
//! it came ([`Value::Other`]); an out-of-band value's octets, which RFC
//! 8010 section 3.8 says a recipient ignores, are passed over. The
//! extension tag 0x7F, which no registered type uses, is refused.
//!
//! The writer writes only what the reader reads back as itself, judged by
//! the reader's own functions, so that a message written and read again
//! is the message: each value read back from its octets, and the whole
//! read back for the reader's bounds -- the request's number, the values
//! in all, the depth and the length of the attributes. It refuses a name
//! or a value longer than the encoding holds, an attribute or a member
//! with no value, a value its type does not hold, and an
//! [`Value::Other`] whose tag is one the reader reads as a type of its own
//! or as no value.

use std::fmt;

/// The longest the attributes of a message may be, in bytes: what comes
/// after them, its document, is not counted.
pub const LONGEST: usize = 4 * 1024 * 1024;

/// The most values a message may hold, every member's in a collection
/// counted.
pub const MOST_VALUES: usize = 65_536;

/// How deep collections may nest.
pub const DEEPEST: usize = 8;

/// The longest a name or a value may be: the encoding's signed short.
const LONGEST_FIELD: usize = 0x7FFF;

/// The tag that ends the attributes.
const END: u8 = 0x03;

/// The first value tag: below it, every tag delimits.
const FIRST_VALUE: u8 = 0x10;

/// The tags of the value types the reader reads as types of their own.
mod tags {
    /// `integer`: four octets, signed.
    pub(super) const INTEGER: u8 = 0x21;
    /// `boolean`: one octet, 0 or 1.
    pub(super) const BOOLEAN: u8 = 0x22;
    /// `enum`: four octets, signed.
    pub(super) const ENUM: u8 = 0x23;
    /// `octetString`: any octets.
    pub(super) const OCTET_STRING: u8 = 0x30;
    /// `dateTime`: RFC 2579's eleven octets.
    pub(super) const DATE_TIME: u8 = 0x31;
    /// `resolution`: two integers and a unit.
    pub(super) const RESOLUTION: u8 = 0x32;
    /// `rangeOfInteger`: a lower and an upper integer.
    pub(super) const RANGE: u8 = 0x33;
    /// `begCollection`: a collection opened.
    pub(super) const BEGIN_COLLECTION: u8 = 0x34;
    /// `textWithLanguage`: a language, then UTF-8 text.
    pub(super) const TEXT_WITH_LANGUAGE: u8 = 0x35;
    /// `nameWithLanguage`: a language, then a UTF-8 name.
    pub(super) const NAME_WITH_LANGUAGE: u8 = 0x36;
    /// `endCollection`: a collection closed.
    pub(super) const END_COLLECTION: u8 = 0x37;
    /// `textWithoutLanguage`: UTF-8 text.
    pub(super) const TEXT: u8 = 0x41;
    /// `nameWithoutLanguage`: a UTF-8 name.
    pub(super) const NAME: u8 = 0x42;
    /// `keyword`: printable ASCII.
    pub(super) const KEYWORD: u8 = 0x44;
    /// `uri`: printable ASCII.
    pub(super) const URI: u8 = 0x45;
    /// `uriScheme`: printable ASCII.
    pub(super) const URI_SCHEME: u8 = 0x46;
    /// `charset`: printable ASCII.
    pub(super) const CHARSET: u8 = 0x47;
    /// `naturalLanguage`: printable ASCII.
    pub(super) const NATURAL_LANGUAGE: u8 = 0x48;
    /// `mimeMediaType`: printable ASCII.
    pub(super) const MIME_MEDIA_TYPE: u8 = 0x49;
    /// `memberAttrName`: a collection's member named.
    pub(super) const MEMBER_NAME: u8 = 0x4A;
    /// `extension`: no registered type uses it.
    pub(super) const EXTENSION: u8 = 0x7F;
}

/// A message: a request or a response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// The protocol's version it says it speaks.
    pub version: Version,
    /// A request's operation, a response's status.
    pub code: u16,
    /// The request's number, which its response repeats: 1 to 2^31 - 1 in
    /// a request, as RFC 8011 section 4.1.1 asks.
    pub request: u32,
    /// Its attribute groups, in the order they came.
    pub groups: Vec<Group>,
    /// What follows the attributes: a request's document, empty where
    /// there is none.
    pub document: Vec<u8>,
}

/// A version of the protocol, as a message says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    /// Its major number.
    pub major: u8,
    /// Its minor number.
    pub minor: u8,
}

impl Version {
    /// IPP/2.0, which IPP Everywhere asks of every printer (PWG 5100.14).
    pub const TWO: Self = Self { major: 2, minor: 0 };
}

impl fmt::Display for Version {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}.{}", self.major, self.minor)
    }
}

/// An attribute group: what its delimiter tag says it holds, and its
/// attributes in the order they came.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    /// Its kind.
    pub tag: Tag,
    /// Its attributes.
    pub attributes: Vec<Attribute>,
}

/// The kind of an attribute group: its delimiter tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tag {
    /// `operation-attributes-tag`, 0x01.
    Operation,
    /// `job-attributes-tag`, 0x02.
    Job,
    /// `printer-attributes-tag`, 0x04.
    Printer,
    /// `unsupported-attributes-tag`, 0x05: what a printer could not honour.
    Unsupported,
    /// `subscription-attributes-tag`, 0x06 (RFC 3995).
    Subscription,
    /// `event-notification-attributes-tag`, 0x07 (RFC 3995).
    EventNotification,
    /// `resource-attributes-tag`, 0x08 (PWG 5100.22).
    Resource,
    /// `document-attributes-tag`, 0x09 (PWG 5100.5).
    Document,
    /// `system-attributes-tag`, 0x0A (PWG 5100.22).
    System,
}

impl Tag {
    /// Every kind, in the order of their tags.
    pub const ALL: [Self; 9] = [
        Self::Operation,
        Self::Job,
        Self::Printer,
        Self::Unsupported,
        Self::Subscription,
        Self::EventNotification,
        Self::Resource,
        Self::Document,
        Self::System,
    ];

    /// The kind `byte` delimits; none for the end of the attributes and
    /// for a tag IPP reserves.
    #[must_use]
    pub fn of(byte: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|tag| tag.byte() == byte)
    }

    /// Its delimiter tag.
    #[must_use]
    pub fn byte(self) -> u8 {
        match self {
            Self::Operation => 0x01,
            Self::Job => 0x02,
            Self::Printer => 0x04,
            Self::Unsupported => 0x05,
            Self::Subscription => 0x06,
            Self::EventNotification => 0x07,
            Self::Resource => 0x08,
            Self::Document => 0x09,
            Self::System => 0x0A,
        }
    }

    /// Its name, as RFC 8010 writes it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Operation => "operation-attributes-tag",
            Self::Job => "job-attributes-tag",
            Self::Printer => "printer-attributes-tag",
            Self::Unsupported => "unsupported-attributes-tag",
            Self::Subscription => "subscription-attributes-tag",
            Self::EventNotification => "event-notification-attributes-tag",
            Self::Resource => "resource-attributes-tag",
            Self::Document => "document-attributes-tag",
            Self::System => "system-attributes-tag",
        }
    }
}

/// An attribute, or a collection's member: its name and its values, one
/// at least.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute {
    /// Its name: a keyword.
    pub name: String,
    /// Its values, in the order they came.
    pub values: Vec<Value>,
}

impl Attribute {
    /// An attribute of `name` with `values`.
    #[must_use]
    pub fn new(name: &str, values: Vec<Value>) -> Self {
        Self {
            name: name.to_owned(),
            values,
        }
    }
}

/// An out-of-band value: one that says why an attribute has no value of
/// its type (RFC 8010 section 3.5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OutOfBand {
    /// `unsupported`, 0x10: the attribute is not supported.
    Unsupported,
    /// `default`, 0x11.
    Default,
    /// `unknown`, 0x12: supported, its value not known.
    Unknown,
    /// `no-value`, 0x13: supported, no value set.
    NoValue,
    /// `not-settable`, 0x15 (RFC 3380).
    NotSettable,
    /// `delete-attribute`, 0x16 (RFC 3380).
    DeleteAttribute,
    /// `admin-define`, 0x17 (RFC 3380).
    AdminDefine,
}

impl OutOfBand {
    /// Every out-of-band value, in the order of their tags.
    pub const ALL: [Self; 7] = [
        Self::Unsupported,
        Self::Default,
        Self::Unknown,
        Self::NoValue,
        Self::NotSettable,
        Self::DeleteAttribute,
        Self::AdminDefine,
    ];

    /// Its tag.
    #[must_use]
    pub fn byte(self) -> u8 {
        match self {
            Self::Unsupported => 0x10,
            Self::Default => 0x11,
            Self::Unknown => 0x12,
            Self::NoValue => 0x13,
            Self::NotSettable => 0x15,
            Self::DeleteAttribute => 0x16,
            Self::AdminDefine => 0x17,
        }
    }
}

/// A date and time as RFC 2579 writes it, which IPP's `dateTime` is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DateTime {
    /// The year.
    pub year: u16,
    /// The month, 1 to 12.
    pub month: u8,
    /// The day, 1 to 31.
    pub day: u8,
    /// The hour, 0 to 23.
    pub hour: u8,
    /// The minute, 0 to 59.
    pub minute: u8,
    /// The second, 0 to 60: a leap second's too.
    pub second: u8,
    /// The tenth of a second, 0 to 9.
    pub decisecond: u8,
    /// Whether the offset from UTC is ahead of it, `+`, rather than behind.
    pub ahead: bool,
    /// The offset's hours, 0 to 14.
    pub offset_hours: u8,
    /// The offset's minutes, 0 to 59.
    pub offset_minutes: u8,
}

/// A resolution: dots across the feed and along it, in the unit IPP
/// numbers (3, dots per inch; 4, dots per centimetre).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Resolution {
    /// Dots across the feed.
    pub across: i32,
    /// Dots along the feed.
    pub along: i32,
    /// The unit's number.
    pub unit: u8,
}

/// A value of an attribute or a member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// An out-of-band value.
    OutOfBand(OutOfBand),
    /// `integer`, 0x21.
    Integer(i32),
    /// `boolean`, 0x22.
    Boolean(bool),
    /// `enum`, 0x23.
    Enum(i32),
    /// `octetString`, 0x30.
    OctetString(Vec<u8>),
    /// `dateTime`, 0x31.
    DateTime(DateTime),
    /// `resolution`, 0x32.
    Resolution(Resolution),
    /// `rangeOfInteger`, 0x33: its lower and its upper bound, the lower
    /// not above the upper.
    Range(i32, i32),
    /// `textWithoutLanguage`, 0x41, or `textWithLanguage`, 0x35, with the
    /// language it names.
    Text {
        /// The text.
        text: String,
        /// The language it is in, where it names one.
        language: Option<String>,
    },
    /// `nameWithoutLanguage`, 0x42, or `nameWithLanguage`, 0x36.
    Name {
        /// The name.
        name: String,
        /// The language it is in, where it names one.
        language: Option<String>,
    },
    /// `keyword`, 0x44.
    Keyword(String),
    /// `uri`, 0x45.
    Uri(String),
    /// `uriScheme`, 0x46.
    UriScheme(String),
    /// `charset`, 0x47.
    Charset(String),
    /// `naturalLanguage`, 0x48.
    NaturalLanguage(String),
    /// `mimeMediaType`, 0x49.
    MimeMediaType(String),
    /// `collection`, 0x34 to 0x37: its members.
    Collection(Vec<Attribute>),
    /// A value of a tag IPP reserves for a type not defined yet, kept as
    /// it came.
    Other {
        /// Its tag.
        tag: u8,
        /// Its octets.
        octets: Vec<u8>,
    },
}

impl Value {
    /// A text without a language.
    #[must_use]
    pub fn text(text: &str) -> Self {
        Self::Text {
            text: text.to_owned(),
            language: None,
        }
    }

    /// A name without a language.
    #[must_use]
    pub fn name(name: &str) -> Self {
        Self::Name {
            name: name.to_owned(),
            language: None,
        }
    }

    /// A keyword.
    #[must_use]
    pub fn keyword(keyword: &str) -> Self {
        Self::Keyword(keyword.to_owned())
    }

    /// Its string: a text's, a name's, or a keyword's, URI's, scheme's,
    /// charset's, language's or media type's; none for a value of another
    /// type.
    #[must_use]
    pub fn string(&self) -> Option<&str> {
        match self {
            Self::Text { text: string, .. }
            | Self::Name { name: string, .. }
            | Self::Keyword(string)
            | Self::Uri(string)
            | Self::UriScheme(string)
            | Self::Charset(string)
            | Self::NaturalLanguage(string)
            | Self::MimeMediaType(string) => Some(string),
            _ => None,
        }
    }

    /// Its number: an integer's or an enum's; none for a value of another
    /// type.
    #[must_use]
    pub fn number(&self) -> Option<i32> {
        match self {
            Self::Integer(number) | Self::Enum(number) => Some(*number),
            _ => None,
        }
    }

    /// The tag it is written with.
    fn tag(&self) -> u8 {
        match self {
            Self::OutOfBand(value) => value.byte(),
            Self::Integer(_) => tags::INTEGER,
            Self::Boolean(_) => tags::BOOLEAN,
            Self::Enum(_) => tags::ENUM,
            Self::OctetString(_) => tags::OCTET_STRING,
            Self::DateTime(_) => tags::DATE_TIME,
            Self::Resolution(_) => tags::RESOLUTION,
            Self::Range(..) => tags::RANGE,
            Self::Text { language: None, .. } => tags::TEXT,
            Self::Text { .. } => tags::TEXT_WITH_LANGUAGE,
            Self::Name { language: None, .. } => tags::NAME,
            Self::Name { .. } => tags::NAME_WITH_LANGUAGE,
            Self::Keyword(_) => tags::KEYWORD,
            Self::Uri(_) => tags::URI,
            Self::UriScheme(_) => tags::URI_SCHEME,
            Self::Charset(_) => tags::CHARSET,
            Self::NaturalLanguage(_) => tags::NATURAL_LANGUAGE,
            Self::MimeMediaType(_) => tags::MIME_MEDIA_TYPE,
            Self::Collection(_) => tags::BEGIN_COLLECTION,
            Self::Other { tag, .. } => *tag,
        }
    }
}

impl Group {
    /// Its attribute of `name`, the first where it holds two.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Attribute> {
        self.attributes
            .iter()
            .find(|attribute| attribute.name == name)
    }
}

impl Message {
    /// A message with no group and no document.
    #[must_use]
    pub fn new(code: u16, request: u32) -> Self {
        Self {
            version: Version::TWO,
            code,
            request,
            groups: Vec::new(),
            document: Vec::new(),
        }
    }

    /// Its first group of `tag`.
    #[must_use]
    pub fn group(&self, tag: Tag) -> Option<&Group> {
        self.groups.iter().find(|group| group.tag == tag)
    }

    /// The message written: its attributes, then its document.
    ///
    /// # Errors
    ///
    /// [`Malformed`] where a name or a value is longer than the encoding
    /// holds or no keyword, an attribute or a member has no value, a value
    /// would not read back as itself -- a date or a range out of its
    /// bounds, a value of an ASCII type that is not printable ASCII, a
    /// language that is not, an [`Value::Other`] whose tag the reader reads
    /// as another type or as no value -- or the whole is past the reader's
    /// `bounds`: a request numbered above 2^31 - 1, more than [`MOST_VALUES`]
    /// values, collections deeper than [`DEEPEST`], attributes longer than
    /// [`LONGEST`].
    pub fn bytes(&self) -> Result<Vec<u8>, Malformed> {
        let mut out = Vec::with_capacity(64 + self.document.len());
        out.extend_from_slice(&[self.version.major, self.version.minor]);
        out.extend_from_slice(&self.code.to_be_bytes());
        out.extend_from_slice(&self.request.to_be_bytes());
        for group in &self.groups {
            out.push(group.tag.byte());
            for attribute in &group.attributes {
                keyword(attribute.name.as_bytes())?;
                written(&mut out, attribute.name.as_bytes(), &attribute.values)?;
            }
        }
        out.push(END);
        // The reader's bounds on the whole, by the reader: each value read
        // back as itself already, the whole is then the message.
        read(&out)?;
        out.extend_from_slice(&self.document);
        Ok(out)
    }
}

atomos_error::error! {
    /// Why a message could not be read, or written.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// The message ends before what it began.
        #[error("the message ends at byte {at}, inside what it began")]
        Truncated {
            /// Where it ends.
            at: usize,
        },
        /// Attributes longer than a message's may be.
        #[error("attributes longer than 4 MiB")]
        Oversized,
        /// More values than a message may hold.
        #[error("more than 65,536 values")]
        Crowded,
        /// Collections nested deeper than they may nest.
        #[error("collections nested more than 8 deep")]
        Deep,
        /// A request's number beyond 2^31 - 1, which no request has.
        #[error("a request number beyond 2^31 - 1")]
        Request,
        /// A delimiter tag IPP reserves.
        #[error("a delimiter tag IPP reserves, 0x{tag:02x}")]
        Group {
            /// The tag.
            tag: u8,
        },
        /// An attribute before any group.
        #[error("an attribute before any group")]
        Ungrouped,
        /// A value without a name that follows no attribute of its group.
        #[error("a value without a name at the start of a group")]
        Unnamed,
        /// A name that is no keyword: empty, or not printable ASCII.
        #[error("a name that is no keyword")]
        Name,
        /// A name or a value longer than the encoding holds: written alone.
        #[error("a name or a value longer than 32,767 bytes")]
        Long,
        /// A value whose length is not its type's.
        #[error("a value of tag 0x{tag:02x} {length} bytes long, which is not its type's length")]
        Length {
            /// Its tag.
            tag: u8,
            /// Its length.
            length: usize,
        },
        /// A boolean that is neither 0 nor 1.
        #[error("a boolean that is neither 0 nor 1")]
        Boolean,
        /// A date and time with a field out of its range.
        #[error("a date and time with a field out of its range")]
        DateTime,
        /// A range whose lower bound is above its upper.
        #[error("a range whose lower bound is above its upper")]
        Range,
        /// A value of an ASCII type -- keyword, URI, scheme, charset,
        /// language, media type, member name -- that is not printable ASCII.
        #[error("a value of tag 0x{tag:02x} that is not printable ASCII")]
        Ascii {
            /// Its tag.
            tag: u8,
        },
        /// A text or a name that is no UTF-8.
        #[error("a text or a name of tag 0x{tag:02x} that is no UTF-8")]
        Utf8 {
            /// Its tag.
            tag: u8,
        },
        /// A text or a name with a language whose lengths do not add up to the
        /// value's.
        #[error("a text or a name with a language whose lengths do not add up")]
        Language,
        /// The extension tag, which no registered type uses.
        #[error("the extension tag 0x7f")]
        Extension,
        /// A member's name, or the end of a collection, outside any
        /// collection.
        #[error("tag 0x{tag:02x} outside any collection")]
        Misplaced {
            /// The tag.
            tag: u8,
        },
        /// A collection that the message ends, or a group begins, inside of.
        #[error("a collection that is never ended")]
        Unended,
        /// A value in a collection that has a name, or comes before any
        /// member's name.
        #[error("a value in a collection with a name, or before any member's name")]
        Member,
        /// An attribute or a member with no value.
        #[error("an attribute or a member with no value")]
        Valueless,
        /// A value of another type carrying a tag the reader reads as a type
        /// of its own, or a delimiter's: written alone.
        #[error("a value of another type with tag 0x{tag:02x}, which is no reserved type's")]
        Tag {
            /// Its tag.
            tag: u8,
        },
    }
}

/// The message `input` holds: its attributes, and every byte after them
/// as its document.
///
/// # Errors
///
/// [`Malformed`] where it ends early, its attributes are longer than
/// [`LONGEST`], hold more than [`MOST_VALUES`] or nest collections deeper
/// than [`DEEPEST`], or any part of it is not what the encoding and its
/// type allow.
pub fn read(input: &[u8]) -> Result<Message, Malformed> {
    let mut cursor = Cursor {
        input,
        at: 0,
        values: 0,
    };
    let version = Version {
        major: cursor.byte()?,
        minor: cursor.byte()?,
    };
    let code = cursor.short()?;
    let request = cursor.integer()?;
    if request > 0x7FFF_FFFF {
        return Err(Malformed::Request);
    }
    let mut groups: Vec<Group> = Vec::new();
    loop {
        let tag = cursor.byte()?;
        if tag == END {
            break;
        }
        if tag < FIRST_VALUE {
            let tag = Tag::of(tag).ok_or(Malformed::Group { tag })?;
            groups.push(Group {
                tag,
                attributes: Vec::new(),
            });
            continue;
        }
        let group = groups.last_mut().ok_or(Malformed::Ungrouped)?;
        let field = cursor.field(tag)?;
        let value = cursor.value(tag, field.value, 1)?;
        if field.name.is_empty() {
            group
                .attributes
                .last_mut()
                .ok_or(Malformed::Unnamed)?
                .values
                .push(value);
        } else {
            group.attributes.push(Attribute {
                name: keyword(field.name)?,
                values: vec![value],
            });
        }
    }
    Ok(Message {
        version,
        code,
        request,
        groups,
        document: input[cursor.at..].to_vec(),
    })
}

/// The attributes of the message `reader` holds, read up to and with
/// their end and no byte further -- its document left in `reader` --
/// framed as the encoding frames them, for [`read`] to read: a request
/// whose document streams is read as far as its attributes, and its
/// document then as it comes.
///
/// # Errors
///
/// What reading `reader` failed with: [`std::io::ErrorKind::UnexpectedEof`]
/// where it ends before the attributes do, and
/// [`std::io::ErrorKind::InvalidData`] where they are longer than
/// [`LONGEST`].
pub fn attributes(reader: &mut dyn std::io::Read) -> Result<Vec<u8>, std::io::Error> {
    let mut taken = Vec::new();
    // The version, the operation or status, and the request's number.
    taken_more(reader, &mut taken, 8)?;
    loop {
        let tag = taken_more(reader, &mut taken, 1)?[0];
        if tag == END {
            return Ok(taken);
        }
        // A group's tag stands alone; a value's, a member's and a
        // collection's are each followed by a name and a value, each by
        // its length.
        if tag >= FIRST_VALUE {
            for _ in 0..2 {
                let length = taken_more(reader, &mut taken, 2)?;
                let length = u16::from_be_bytes([length[0], length[1]]);
                taken_more(reader, &mut taken, usize::from(length))?;
            }
        }
    }
}

/// The next `length` bytes of `reader`, added to `taken`, which is held to
/// [`LONGEST`].
fn taken_more<'a>(
    reader: &mut dyn std::io::Read,
    taken: &'a mut Vec<u8>,
    length: usize,
) -> Result<&'a [u8], std::io::Error> {
    let start = taken.len();
    if start + length > LONGEST {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            Malformed::Oversized,
        ));
    }
    taken.resize(start + length, 0);
    reader.read_exact(&mut taken[start..])?;
    Ok(&taken[start..])
}

/// A name and a value as the encoding frames them, after their tag.
struct Field<'a> {
    name: &'a [u8],
    value: &'a [u8],
}

/// A reader of a message, where it is and how many values it read.
struct Cursor<'a> {
    input: &'a [u8],
    at: usize,
    values: usize,
}

impl<'a> Cursor<'a> {
    /// The next `length` bytes.
    fn take(&mut self, length: usize) -> Result<&'a [u8], Malformed> {
        let end = self.at + length;
        let taken = self.input.get(self.at..end).ok_or(Malformed::Truncated {
            at: self.input.len(),
        })?;
        if end > LONGEST {
            return Err(Malformed::Oversized);
        }
        self.at = end;
        Ok(taken)
    }

    /// The next byte.
    fn byte(&mut self) -> Result<u8, Malformed> {
        Ok(self.take(1)?[0])
    }

    /// The next two bytes, as a number in network order.
    fn short(&mut self) -> Result<u16, Malformed> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    /// The next four bytes, as a number in network order.
    fn integer(&mut self) -> Result<u32, Malformed> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// The name and the value after a value's `tag`, each by its length.
    fn field(&mut self, tag: u8) -> Result<Field<'a>, Malformed> {
        if tag == tags::EXTENSION {
            return Err(Malformed::Extension);
        }
        self.values += 1;
        if self.values > MOST_VALUES {
            return Err(Malformed::Crowded);
        }
        let name = self.sized()?;
        let value = self.sized()?;
        Ok(Field { name, value })
    }

    /// The bytes a length before them says.
    fn sized(&mut self) -> Result<&'a [u8], Malformed> {
        let length = usize::from(self.short()?);
        if length > LONGEST_FIELD {
            return Err(Malformed::Long);
        }
        self.take(length)
    }

    /// The value of `tag` whose octets are `octets`, `depth` collections
    /// in -- the collection it begins read on.
    fn value(&mut self, tag: u8, octets: &'a [u8], depth: usize) -> Result<Value, Malformed> {
        match tag {
            tags::BEGIN_COLLECTION => {
                if !octets.is_empty() {
                    return Err(Malformed::Length {
                        tag,
                        length: octets.len(),
                    });
                }
                self.collection(depth)
            }
            tags::END_COLLECTION | tags::MEMBER_NAME => Err(Malformed::Misplaced { tag }),
            _ => typed(tag, octets),
        }
    }

    /// The members of a collection begun `depth` collections in, to its
    /// end.
    fn collection(&mut self, depth: usize) -> Result<Value, Malformed> {
        if depth > DEEPEST {
            return Err(Malformed::Deep);
        }
        let mut members: Vec<Attribute> = Vec::new();
        loop {
            let tag = self.byte()?;
            if tag < FIRST_VALUE {
                return Err(Malformed::Unended);
            }
            let field = self.field(tag)?;
            if !field.name.is_empty() {
                return Err(Malformed::Member);
            }
            match tag {
                tags::END_COLLECTION => {
                    if !field.value.is_empty() {
                        return Err(Malformed::Length {
                            tag,
                            length: field.value.len(),
                        });
                    }
                    if members
                        .last()
                        .is_some_and(|member| member.values.is_empty())
                    {
                        return Err(Malformed::Valueless);
                    }
                    return Ok(Value::Collection(members));
                }
                tags::MEMBER_NAME => {
                    if members
                        .last()
                        .is_some_and(|member| member.values.is_empty())
                    {
                        return Err(Malformed::Valueless);
                    }
                    members.push(Attribute {
                        name: keyword(field.value)?,
                        values: Vec::new(),
                    });
                }
                _ => {
                    let value = self.value(tag, field.value, depth + 1)?;
                    members
                        .last_mut()
                        .ok_or(Malformed::Member)?
                        .values
                        .push(value);
                }
            }
        }
    }
}

/// A name as a keyword: printable ASCII, not empty.
fn keyword(name: &[u8]) -> Result<String, Malformed> {
    if name.is_empty() || !name.iter().all(|byte| (0x21..=0x7E).contains(byte)) {
        return Err(Malformed::Name);
    }
    Ok(name.iter().map(|byte| char::from(*byte)).collect())
}

/// The value of `tag`, which neither begins nor ends a collection nor
/// names a member, from its `octets`.
fn typed(tag: u8, octets: &[u8]) -> Result<Value, Malformed> {
    let length = |expected: usize| {
        if octets.len() == expected {
            Ok(())
        } else {
            Err(Malformed::Length {
                tag,
                length: octets.len(),
            })
        }
    };
    let number = |octets: &[u8]| i32::from_be_bytes([octets[0], octets[1], octets[2], octets[3]]);
    if let Some(out_of_band) = OutOfBand::ALL.into_iter().find(|value| value.byte() == tag) {
        return Ok(Value::OutOfBand(out_of_band));
    }
    Ok(match tag {
        tags::INTEGER => {
            length(4)?;
            Value::Integer(number(octets))
        }
        tags::ENUM => {
            length(4)?;
            Value::Enum(number(octets))
        }
        tags::BOOLEAN => {
            length(1)?;
            match octets[0] {
                0 => Value::Boolean(false),
                1 => Value::Boolean(true),
                _ => return Err(Malformed::Boolean),
            }
        }
        tags::OCTET_STRING => Value::OctetString(octets.to_vec()),
        tags::DATE_TIME => {
            length(11)?;
            Value::DateTime(date_time(octets)?)
        }
        tags::RESOLUTION => {
            length(9)?;
            Value::Resolution(Resolution {
                across: number(&octets[..4]),
                along: number(&octets[4..8]),
                unit: octets[8],
            })
        }
        tags::RANGE => {
            length(8)?;
            let (lower, upper) = (number(&octets[..4]), number(&octets[4..]));
            if lower > upper {
                return Err(Malformed::Range);
            }
            Value::Range(lower, upper)
        }
        tags::TEXT_WITH_LANGUAGE | tags::NAME_WITH_LANGUAGE => {
            let (language, string) = with_language(tag, octets)?;
            if tag == tags::TEXT_WITH_LANGUAGE {
                Value::Text {
                    text: string,
                    language: Some(language),
                }
            } else {
                Value::Name {
                    name: string,
                    language: Some(language),
                }
            }
        }
        tags::TEXT => Value::Text {
            text: utf8(tag, octets)?,
            language: None,
        },
        tags::NAME => Value::Name {
            name: utf8(tag, octets)?,
            language: None,
        },
        tags::KEYWORD => Value::Keyword(ascii(tag, octets)?),
        tags::URI => Value::Uri(ascii(tag, octets)?),
        tags::URI_SCHEME => Value::UriScheme(ascii(tag, octets)?),
        tags::CHARSET => Value::Charset(ascii(tag, octets)?),
        tags::NATURAL_LANGUAGE => Value::NaturalLanguage(ascii(tag, octets)?),
        tags::MIME_MEDIA_TYPE => Value::MimeMediaType(ascii(tag, octets)?),
        _ => Value::Other {
            tag,
            octets: octets.to_vec(),
        },
    })
}

/// RFC 2579's eleven octets, each field held to its range.
fn date_time(octets: &[u8]) -> Result<DateTime, Malformed> {
    let ahead = match octets[8] {
        b'+' => true,
        b'-' => false,
        _ => return Err(Malformed::DateTime),
    };
    let value = DateTime {
        year: u16::from_be_bytes([octets[0], octets[1]]),
        month: octets[2],
        day: octets[3],
        hour: octets[4],
        minute: octets[5],
        second: octets[6],
        decisecond: octets[7],
        ahead,
        offset_hours: octets[9],
        offset_minutes: octets[10],
    };
    let in_range = (1..=12).contains(&value.month)
        && (1..=31).contains(&value.day)
        && value.hour <= 23
        && value.minute <= 59
        && value.second <= 60
        && value.decisecond <= 9
        && value.offset_hours <= 14
        && value.offset_minutes <= 59;
    if in_range {
        Ok(value)
    } else {
        Err(Malformed::DateTime)
    }
}

/// A text's or a name's language and string, each after its length.
fn with_language(tag: u8, octets: &[u8]) -> Result<(String, String), Malformed> {
    let part = |at: usize| -> Result<(&[u8], usize), Malformed> {
        let length = octets
            .get(at..at + 2)
            .map(|bytes| usize::from(u16::from_be_bytes([bytes[0], bytes[1]])))
            .ok_or(Malformed::Language)?;
        let part = octets
            .get(at + 2..at + 2 + length)
            .ok_or(Malformed::Language)?;
        Ok((part, at + 2 + length))
    };
    let (language, at) = part(0)?;
    let (string, end) = part(at)?;
    if end != octets.len() {
        return Err(Malformed::Language);
    }
    Ok((ascii(tag, language)?, utf8(tag, string)?))
}

/// `octets` as UTF-8.
fn utf8(tag: u8, octets: &[u8]) -> Result<String, Malformed> {
    String::from_utf8(octets.to_vec()).map_err(|_| Malformed::Utf8 { tag })
}

/// `octets` as printable ASCII, a space among it.
fn ascii(tag: u8, octets: &[u8]) -> Result<String, Malformed> {
    if is_printable(octets) {
        Ok(octets.iter().map(|byte| char::from(*byte)).collect())
    } else {
        Err(Malformed::Ascii { tag })
    }
}

/// Whether every byte of `octets` is printable ASCII or a space.
fn is_printable(octets: &[u8]) -> bool {
    octets.iter().all(|byte| (0x20..=0x7E).contains(byte))
}

/// An attribute of `name`, a keyword, with `values` -- or a collection's
/// member, with an empty name -- appended to `out`: its first value under
/// its name, the rest under none.
fn written(out: &mut Vec<u8>, name: &[u8], values: &[Value]) -> Result<(), Malformed> {
    if values.is_empty() {
        return Err(Malformed::Valueless);
    }
    for (index, value) in values.iter().enumerate() {
        let name = if index == 0 { name } else { &[][..] };
        written_value(out, name, value)?;
    }
    Ok(())
}

/// One value of `name` appended to `out`.
fn written_value(out: &mut Vec<u8>, name: &[u8], value: &Value) -> Result<(), Malformed> {
    let tag = value.tag();
    if let Value::Collection(members) = value {
        framed(out, tags::BEGIN_COLLECTION, name, &[])?;
        for member in members {
            keyword(member.name.as_bytes())?;
            framed(out, tags::MEMBER_NAME, &[], member.name.as_bytes())?;
            written(out, &[], &member.values)?;
        }
        return framed(out, tags::END_COLLECTION, &[], &[]);
    }
    let octets = octets(value)?;
    // Written only as what the reader reads back: a date out of its
    // ranges, a range upside down or an ASCII type that is not are
    // refused here, by the reader's own judgement, not sent.
    if typed(tag, &octets)? != *value {
        return Err(Malformed::Tag { tag });
    }
    framed(out, tag, name, &octets)
}

/// The octets of `value`, which is no collection.
fn octets(value: &Value) -> Result<Vec<u8>, Malformed> {
    Ok(match value {
        Value::OutOfBand(_) | Value::Collection(_) => Vec::new(),
        Value::Integer(number) | Value::Enum(number) => number.to_be_bytes().to_vec(),
        Value::Boolean(value) => vec![u8::from(*value)],
        Value::OctetString(octets) => octets.clone(),
        Value::DateTime(value) => {
            let mut octets = value.year.to_be_bytes().to_vec();
            octets.extend_from_slice(&[
                value.month,
                value.day,
                value.hour,
                value.minute,
                value.second,
                value.decisecond,
                if value.ahead { b'+' } else { b'-' },
                value.offset_hours,
                value.offset_minutes,
            ]);
            octets
        }
        Value::Resolution(value) => {
            let mut octets = value.across.to_be_bytes().to_vec();
            octets.extend_from_slice(&value.along.to_be_bytes());
            octets.push(value.unit);
            octets
        }
        Value::Range(lower, upper) => {
            let mut octets = lower.to_be_bytes().to_vec();
            octets.extend_from_slice(&upper.to_be_bytes());
            octets
        }
        Value::Text {
            text: string,
            language: Some(language),
        }
        | Value::Name {
            name: string,
            language: Some(language),
        } => {
            let mut octets = Vec::with_capacity(4 + language.len() + string.len());
            for part in [language.as_bytes(), string.as_bytes()] {
                let length = u16::try_from(part.len()).map_err(|_| Malformed::Long)?;
                octets.extend_from_slice(&length.to_be_bytes());
                octets.extend_from_slice(part);
            }
            octets
        }
        Value::Text { text: string, .. }
        | Value::Name { name: string, .. }
        | Value::Keyword(string)
        | Value::Uri(string)
        | Value::UriScheme(string)
        | Value::Charset(string)
        | Value::NaturalLanguage(string)
        | Value::MimeMediaType(string) => string.as_bytes().to_vec(),
        // A tag of a type the reader knows reads back as that type, and
        // is refused by the caller's comparison.
        Value::Other { tag, octets } => {
            let reserved = *tag >= FIRST_VALUE
                && !matches!(
                    *tag,
                    tags::EXTENSION
                        | tags::BEGIN_COLLECTION
                        | tags::END_COLLECTION
                        | tags::MEMBER_NAME
                );
            if !reserved {
                return Err(Malformed::Tag { tag: *tag });
            }
            octets.clone()
        }
    })
}

/// A value's tag, its name and its octets, each after its length,
/// appended to `out`.
fn framed(out: &mut Vec<u8>, tag: u8, name: &[u8], octets: &[u8]) -> Result<(), Malformed> {
    out.push(tag);
    for part in [name, octets] {
        if part.len() > LONGEST_FIELD {
            return Err(Malformed::Long);
        }
        let length = u16::try_from(part.len()).map_err(|_| Malformed::Long)?;
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(part);
    }
    Ok(())
}
