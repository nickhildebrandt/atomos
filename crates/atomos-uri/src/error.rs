// SPDX-License-Identifier: MIT OR Apache-2.0

//! Why a text is no URI reference, an authority or a query, or why a
//! reference has no normal form: the fault, said by what was expected
//! where it stands, and the byte it stands at.

use std::fmt;

atomos_error::error! {
    /// A text refused, or a reference that has no normal form: what is wrong,
    /// and the byte -- counted from the text's first, or the written
    /// reference's for [`Reference::normalised`](crate::Reference::normalised)
    /// -- where it is; for a `%` not followed by two hexadecimal digits, the
    /// `%`'s.
    #[error("{fault}, at byte {offset}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Error {
        /// What is wrong.
        pub fault: Fault,
        /// Where it stands.
        pub offset: usize,
    }
}

impl Error {
    /// The fault `fault` at `offset`.
    pub(crate) fn new(fault: Fault, offset: usize) -> Self {
        Self { fault, offset }
    }

    /// The component the fault stands in.
    #[must_use]
    pub fn component(&self) -> Component {
        self.fault.component()
    }

    /// The error said without any text of what was read ([`Unquoted`]).
    #[must_use]
    pub fn unquoted(&self) -> Unquoted {
        Unquoted(self.clone())
    }
}

/// What is wrong with a text or a reference, each fault said alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fault {
    /// A scheme that does not begin with a letter, or is empty (RFC 3986
    /// section 3.1).
    SchemeStart,
    /// A scheme holding a byte other than ASCII's letters, digits, `+`,
    /// `-` and `.` (section 3.1).
    SchemeByte(u8),
    /// A byte its component does not take (RFC 3986 appendix A).
    Byte {
        /// The component.
        component: Component,
        /// The byte.
        byte: u8,
    },
    /// A byte the user information does not take, not named: the user
    /// information holds a password, which a refusal never shows.
    Credential,
    /// A `%` not followed by two hexadecimal digits (section 2.1).
    Escape(Component),
    /// An IP literal with no closing `]` (section 3.2.2).
    Unclosed,
    /// An IPv6 address written without its brackets, whose colons would
    /// read as a port's (RFC 3986 section 3.2.2).
    Unbracketed(String),
    /// An IP literal that is no IPv6 address: an address of a version to
    /// come (`IPvFuture`), which nothing reaches, among them.
    Literal(String),
    /// A byte other than `:` after an IP literal's `]`.
    AfterLiteral(u8),
    /// A port that is no number from 0 to 65535 (section 3.2.3).
    Port(String),
    /// A host's name with an empty label: `a..b`, a leading dot, or two
    /// trailing ones.
    EmptyLabel,
    /// A host's name holding a byte no label holds: a label is ASCII's
    /// letters, digits, `-` and `_` ([`is_name_label`](crate::is_name_label)).
    LabelByte(u8),
    /// A host's name whose last label is a number, decimal or hexadecimal,
    /// that is no IPv4 address written as four decimal numbers without
    /// leading zeros: what a resolver reads as an address written
    /// otherwise (`127.1`, `2130706433`, `0x7f.0.0.1`, `0177.0.0.1`).
    Numeric(String),
    /// An escaped `/` in a path, `%2F`: a server behind may read it as a
    /// segment's end.
    EscapedSlash,
    /// An escaped `\` in a path, `%5C`: a server behind may read it as a
    /// `/`.
    EscapedBackslash,
    /// An escaped zero byte in a path, `%00`: a server behind may read it
    /// as the path's end.
    EscapedZero,
    /// A dot segment in a path written with an escape, `%2E` or `.%2e`:
    /// normalising would remove a segment its writer did not write as one.
    EscapedDotSegment,
    /// A `;` in a path, a segment's parameter, where the caller asks for
    /// none ([`Parameters::Refused`](crate::Parameters::Refused)).
    Parameter,
    /// A query's name or value that does not decode to UTF-8.
    QueryText,
}

impl Fault {
    /// The component the fault stands in.
    #[must_use]
    pub fn component(&self) -> Component {
        match self {
            Self::SchemeStart | Self::SchemeByte(_) => Component::Scheme,
            Self::Credential => Component::Userinfo,
            Self::Byte { component, .. } | Self::Escape(component) => *component,
            Self::Unclosed
            | Self::Unbracketed(_)
            | Self::Literal(_)
            | Self::AfterLiteral(_)
            | Self::EmptyLabel
            | Self::LabelByte(_)
            | Self::Numeric(_) => Component::Host,
            Self::Port(_) => Component::Port,
            Self::EscapedSlash
            | Self::EscapedBackslash
            | Self::EscapedZero
            | Self::EscapedDotSegment
            | Self::Parameter => Component::Path,
            Self::QueryText => Component::Query,
        }
    }
}

impl fmt::Display for Fault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.say(formatter, Quoting::Quoted)
    }
}

/// Whether a fault's sentence quotes the text it names -- a host, a port,
/// an IP literal -- or says the part without it ([`Unquoted`]).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Quoting {
    /// The text quoted.
    Quoted,
    /// The part named alone.
    Unquoted,
}

impl Fault {
    /// The fault's sentence, quoting the text it names or not.
    fn say(&self, formatter: &mut fmt::Formatter<'_>, quoting: Quoting) -> Result<(), fmt::Error> {
        // The text a fault names, in quotes and a space after them, where
        // it is quoted; nothing where it is not.
        let quoted = |text: &str| match quoting {
            Quoting::Quoted => format!("\"{text}\" "),
            Quoting::Unquoted => String::new(),
        };
        match self {
            Self::SchemeStart => formatter.write_str("the scheme does not begin with a letter"),
            Self::SchemeByte(byte) => write!(
                formatter,
                "the scheme holds {}, where only letters, digits, `+`, `-` and `.` stand",
                Shown(*byte)
            ),
            Self::Byte { component, byte } => write!(
                formatter,
                "the {component} holds {}, a byte it does not take",
                Shown(*byte)
            ),
            Self::Credential => {
                formatter.write_str("the user information holds a byte it does not take")
            }
            Self::Escape(component) => write!(
                formatter,
                "the {component} holds a `%` not followed by two hexadecimal digits"
            ),
            Self::Unclosed => formatter.write_str("the IPv6 literal has no closing `]`"),
            Self::Unbracketed(host) => write!(
                formatter,
                "the host {}is an IPv6 address without its brackets",
                quoted(host)
            ),
            Self::Literal(literal) => write!(
                formatter,
                "the IP literal {}is no IPv6 address",
                quoted(literal)
            ),
            Self::AfterLiteral(byte) => write!(
                formatter,
                "the IPv6 literal's `]` is followed by {}, where only `:` and the port stand",
                Shown(*byte)
            ),
            Self::Port(port) => write!(
                formatter,
                "the port {}is no number from 0 to 65535",
                quoted(port)
            ),
            Self::EmptyLabel => formatter.write_str("the host's name has an empty label"),
            Self::LabelByte(byte) => write!(
                formatter,
                "the host's name holds {}, where only letters, digits, `-` and `_` stand",
                Shown(*byte)
            ),
            Self::Numeric(name) => write!(
                formatter,
                "the host {}ends in a number and is no IPv4 address written as four decimal \
                 numbers without leading zeros",
                quoted(name)
            ),
            Self::EscapedSlash => formatter.write_str("the path holds an escaped `/`, `%2F`"),
            Self::EscapedBackslash => formatter.write_str("the path holds an escaped `\\`, `%5C`"),
            Self::EscapedZero => formatter.write_str("the path holds an escaped zero byte, `%00`"),
            Self::EscapedDotSegment => {
                formatter.write_str("the path holds a dot segment written with an escape")
            }
            Self::Parameter => formatter.write_str("the path holds a parameter, `;`"),
            Self::QueryText => {
                formatter.write_str("the query holds a name or a value that decodes to no UTF-8")
            }
        }
    }
}

atomos_error::error! {
    /// An [`Error`] said without any text of what was read: the part the fault
    /// stands in, what the part takes, the byte, and where it stands -- the
    /// form for a text that may hold a secret, an address a person wrote with
    /// an account in it, a token in its query.
    ///
    /// The plain form quotes a host, a port or an IP literal it refuses
    /// ([`Fault::Port`], [`Fault::Numeric`], [`Fault::Unbracketed`],
    /// [`Fault::Literal`]); a quoted host or port may be user information cut
    /// off before its `@`. The reader ends an authority at the first `/`, `?`
    /// or `#` and looks for its `@` only before them (RFC 3986 section 3.2), so
    /// a password holding one of them is read as a host and a port:
    /// `https://ship:s3cret#PW@example.com` names the port `s3cret`, which this
    /// form leaves out.
    ///
    /// ```
    /// use atomos_uri::Reference;
    ///
    /// let refused = Reference::read("https://ship:s3cret#PW@example.com").map_err(|error| error.unquoted());
    /// assert_eq!(
    ///     refused.map_err(|unquoted| unquoted.to_string()),
    ///     Err("the port is no number from 0 to 65535, at byte 13".to_owned()),
    /// );
    /// ```
    #[error("{}, at byte {}", Unquoting(&.0.fault), .0.offset)]
    #[derive(Clone, PartialEq, Eq)]
    pub struct Unquoted(Error);
}

impl Unquoted {
    /// What is wrong, to judge by: its sentence ([`fmt::Display`]) quotes
    /// what [`Unquoted`] leaves out.
    #[must_use]
    pub fn fault(&self) -> &Fault {
        &self.0.fault
    }

    /// The component the fault stands in.
    #[must_use]
    pub fn component(&self) -> Component {
        self.0.component()
    }

    /// The byte it stands at.
    #[must_use]
    pub fn offset(&self) -> usize {
        self.0.offset
    }
}

/// A fault's sentence that names its part alone, quoting none of its text.
struct Unquoting<'a>(&'a Fault);

impl fmt::Display for Unquoting<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.say(formatter, Quoting::Unquoted)
    }
}

impl fmt::Debug for Unquoted {
    /// As it is said: a failed assertion prints no more than a refusal.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Unquoted({self})")
    }
}

/// A byte as a refusal shows it: a graphic ASCII character in backquotes,
/// any other byte by its value.
struct Shown(u8);

impl fmt::Display for Shown {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_ascii_graphic() {
            write!(formatter, "`{}`", char::from(self.0))
        } else {
            write!(formatter, "the byte 0x{:02X}", self.0)
        }
    }
}

/// A component of a URI reference (RFC 3986 section 3), an authority's
/// three among them (section 3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Component {
    /// Its scheme (section 3.1).
    Scheme,
    /// Its authority's user information (section 3.2.1).
    Userinfo,
    /// Its authority's host (section 3.2.2).
    Host,
    /// Its authority's port (section 3.2.3).
    Port,
    /// Its path (section 3.3).
    Path,
    /// Its query (section 3.4).
    Query,
    /// Its fragment (section 3.5).
    Fragment,
}

impl fmt::Display for Component {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Scheme => "scheme",
            Self::Userinfo => "user information",
            Self::Host => "host",
            Self::Port => "port",
            Self::Path => "path",
            Self::Query => "query",
            Self::Fragment => "fragment",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Component, Error, Fault};

    /// Every fault of a scheme, a byte, an escape and an IP literal once,
    /// with its component and its sentence.
    fn every_fault() -> Vec<(Fault, Component, &'static str)> {
        let byte = |component, byte| Fault::Byte { component, byte };
        vec![
            (
                Fault::SchemeStart,
                Component::Scheme,
                "the scheme does not begin with a letter",
            ),
            (
                Fault::SchemeByte(b'_'),
                Component::Scheme,
                "the scheme holds `_`, where only letters, digits, `+`, `-` and `.` stand",
            ),
            (
                byte(Component::Path, b' '),
                Component::Path,
                "the path holds the byte 0x20, a byte it does not take",
            ),
            (
                byte(Component::Fragment, b'#'),
                Component::Fragment,
                "the fragment holds `#`, a byte it does not take",
            ),
            (
                Fault::Credential,
                Component::Userinfo,
                "the user information holds a byte it does not take",
            ),
            (
                Fault::Escape(Component::Query),
                Component::Query,
                "the query holds a `%` not followed by two hexadecimal digits",
            ),
            (
                Fault::Unclosed,
                Component::Host,
                "the IPv6 literal has no closing `]`",
            ),
            (
                Fault::Unbracketed("::1".to_owned()),
                Component::Host,
                "the host \"::1\" is an IPv6 address without its brackets",
            ),
            (
                Fault::Literal("v1.x".to_owned()),
                Component::Host,
                "the IP literal \"v1.x\" is no IPv6 address",
            ),
            (
                Fault::AfterLiteral(b'x'),
                Component::Host,
                "the IPv6 literal's `]` is followed by `x`, where only `:` and the port stand",
            ),
        ]
    }

    /// Every fault of a port, a host's name and a path once, with its
    /// component and its sentence.
    fn every_later_fault() -> Vec<(Fault, Component, &'static str)> {
        vec![
            (
                Fault::Port("x".to_owned()),
                Component::Port,
                "the port \"x\" is no number from 0 to 65535",
            ),
            (
                Fault::EmptyLabel,
                Component::Host,
                "the host's name has an empty label",
            ),
            (
                Fault::LabelByte(0xC3),
                Component::Host,
                "the host's name holds the byte 0xC3, where only letters, digits, `-` and `_` stand",
            ),
            (
                Fault::Numeric("127.1".to_owned()),
                Component::Host,
                "the host \"127.1\" ends in a number and is no IPv4 address written as four \
                 decimal numbers without leading zeros",
            ),
            (
                Fault::EscapedSlash,
                Component::Path,
                "the path holds an escaped `/`, `%2F`",
            ),
            (
                Fault::EscapedBackslash,
                Component::Path,
                "the path holds an escaped `\\`, `%5C`",
            ),
            (
                Fault::EscapedZero,
                Component::Path,
                "the path holds an escaped zero byte, `%00`",
            ),
            (
                Fault::EscapedDotSegment,
                Component::Path,
                "the path holds a dot segment written with an escape",
            ),
            (
                Fault::Parameter,
                Component::Path,
                "the path holds a parameter, `;`",
            ),
            (
                Fault::QueryText,
                Component::Query,
                "the query holds a name or a value that decodes to no UTF-8",
            ),
        ]
    }

    /// Verifies: REQ-FORMAT-279, REQ-FORMAT-280. Technique: partition,
    /// every fault once. Oracle: specification, each fault says what was
    /// expected, in its component, and the byte it stands at; a byte of the
    /// user information is never shown.
    #[test]
    fn every_fault_is_said_in_its_component() {
        for (fault, component, sentence) in every_fault().into_iter().chain(every_later_fault()) {
            let error = Error::new(fault, 7);
            assert_eq!(error.component(), component, "{sentence}");
            assert_eq!(atomos_error::said(&error), format!("{sentence}, at byte 7"));
        }
    }

    /// Verifies: REQ-FORMAT-290. Technique: partition, every fault once,
    /// those that quote a text and those that do not. Oracle:
    /// specification, the fault said by its part, what the part takes and
    /// its byte, without the text: the same sentence where the plain form
    /// quotes nothing, and that sentence less its quotation where it does.
    #[test]
    fn every_fault_is_said_unquoted_by_its_part() {
        let unquoted = [
            (
                "the host \"::1\" is an IPv6 address without its brackets",
                "the host is an IPv6 address without its brackets",
            ),
            (
                "the IP literal \"v1.x\" is no IPv6 address",
                "the IP literal is no IPv6 address",
            ),
            (
                "the port \"x\" is no number from 0 to 65535",
                "the port is no number from 0 to 65535",
            ),
            (
                "the host \"127.1\" ends in a number and is no IPv4 address written as four \
                 decimal numbers without leading zeros",
                "the host ends in a number and is no IPv4 address written as four decimal \
                 numbers without leading zeros",
            ),
        ];
        for (fault, component, sentence) in every_fault().into_iter().chain(every_later_fault()) {
            let error = Error::new(fault.clone(), 7);
            let said = unquoted
                .iter()
                .find(|(quoted, _)| *quoted == sentence)
                .map_or(sentence, |(_, unquoted)| unquoted);
            let shown = error.unquoted();
            assert_eq!(atomos_error::said(&shown), format!("{said}, at byte 7"));
            assert_eq!(format!("{shown:?}"), format!("Unquoted({said}, at byte 7)"));
            assert_eq!(
                (shown.fault(), shown.component(), shown.offset()),
                (&fault, component, 7)
            );
            assert!(!shown.to_string().contains('"'), "{shown}");
        }
    }
}
