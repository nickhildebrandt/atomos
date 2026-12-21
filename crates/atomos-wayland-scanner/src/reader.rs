// SPDX-License-Identifier: Apache-2.0
//
// From wayland-scanner 0.31.11 (`src/parse.rs`) by Elinor Berger and the
// wayland-rs contributors, under the MIT licence, whose notice is in this
// crate's ATTRIBUTION.md; rewritten for atomos to refuse what it does not
// read instead of panicking or passing over it.

//! A protocol's XML read into its [`Protocol`]: [`read`].
//!
//! The grammar is `wayland.dtd`'s, held strictly. An element or an
//! attribute the DTD does not give the element it is in is refused, not
//! passed over: a newer release of the XML that says something new is a
//! failure to read and look at, never code generated as if it had not said
//! it. So is a value that is not one -- a version that is no number, a
//! name that is no identifier, `allow-null` on a kind that cannot be null
//! -- and text where only elements go. A name is an ASCII identifier, so
//! nothing the XML says can become anything but a name in the generated
//! code.
//!
//! The text of a description and of the copyright is kept as written, its
//! character and entity references resolved; what it becomes in Rust's
//! documentation is [`crate::documentation`]'s.

use std::borrow::Cow;

use quick_xml::Reader;
use quick_xml::events::attributes::Attribute;
use quick_xml::events::{BytesRef, BytesStart, Event};

use crate::protocol::{
    Argument, Description, Entry, Enumeration, Interface, Kind, Message, Protocol,
};

/// The most bytes a protocol's XML may hold: `wayland.xml`, the largest,
/// holds 140 KiB.
pub const MOST_BYTES: usize = 4 << 20;

/// Why a protocol's XML was refused: what was found, and the byte it was
/// found at.
#[derive(Debug, thiserror::Error)]
#[error("the protocol's XML at byte {offset}")]
pub struct Refused {
    /// The byte of the XML the reader had come to.
    pub offset: u64,
    /// What was wrong there.
    #[source]
    pub why: Invalid,
}

/// What was wrong with a protocol's XML.
#[derive(Debug, thiserror::Error)]
pub enum Invalid {
    /// The text is past [`MOST_BYTES`].
    #[error("{0} bytes, past the {MOST_BYTES} a protocol is read up to")]
    Large(usize),
    /// The text is no well-formed XML.
    #[error("not well-formed XML")]
    Malformed(#[source] quick_xml::Error),
    /// A character or entity reference that names no character.
    #[error("the reference &{0}; names no character")]
    Reference(String),
    /// A character the generated Rust could not carry in its documentation:
    /// a control character other than a tab or a line feed -- rustc refuses
    /// a lone carriage return in a comment -- or one that turns the
    /// direction of text, which rustc refuses in any comment.
    #[error("the character U+{code:04X} inside <{within}>, which generated Rust cannot carry")]
    Character {
        /// The character's code point.
        code: u32,
        /// The element it was found in or on.
        within: &'static str,
    },
    /// The text ends inside an element.
    #[error("the text ends inside <{within}>")]
    Unclosed {
        /// The element left open.
        within: &'static str,
    },
    /// The document's element is not `<protocol>`, or there is none.
    #[error("the document is no <protocol>")]
    NoProtocol,
    /// An element where the DTD has none of that name.
    #[error("a <{element}> inside <{within}>, which the DTD does not allow")]
    Element {
        /// The element found.
        element: String,
        /// The element it was found in.
        within: &'static str,
    },
    /// Text inside an element whose content is elements alone.
    #[error("text inside <{within}>, which holds elements alone")]
    Text {
        /// The element it was found in.
        within: &'static str,
    },
    /// An element given twice where the DTD allows it once.
    #[error("a second <{element}> inside <{within}>")]
    Twice {
        /// The element given twice.
        element: &'static str,
        /// The element it was found in.
        within: &'static str,
    },
    /// A second element of one name where names are the generated code's.
    #[error("a second <{element}> named {name}")]
    Named {
        /// The element.
        element: &'static str,
        /// The name given twice.
        name: String,
    },
    /// An element the DTD asks for is not there.
    #[error("<{within}> has no <{element}>")]
    Lacking {
        /// The element asked for.
        element: &'static str,
        /// The element it is missing from.
        within: &'static str,
    },
    /// An attribute the DTD does not give the element.
    #[error("an attribute {attribute} on <{element}>, which the DTD does not give it")]
    Attribute {
        /// The attribute found.
        attribute: String,
        /// The element it is on.
        element: &'static str,
    },
    /// An attribute the DTD requires is not there.
    #[error("<{element}> has no {attribute}")]
    Missing {
        /// The attribute required.
        attribute: &'static str,
        /// The element it is missing from.
        element: &'static str,
    },
    /// An attribute's value is not one of what it takes.
    #[error("{attribute}=\"{value}\" on <{element}> is not {takes}")]
    Value {
        /// The attribute.
        attribute: &'static str,
        /// The element it is on.
        element: &'static str,
        /// The value given.
        value: String,
        /// What the attribute takes.
        takes: &'static str,
    },
}

/// Reads a protocol's XML.
///
/// # Errors
///
/// [`Refused`] for a text past [`MOST_BYTES`], for XML that is not
/// well-formed, and for anything `wayland.dtd` does not allow or a value an
/// attribute does not take, with the byte where it was found.
pub fn read(text: &str) -> Result<Protocol, Refused> {
    if text.len() > MOST_BYTES {
        return Err(Refused {
            offset: 0,
            why: Invalid::Large(text.len()),
        });
    }
    let mut reader = Reader::from_str(text);
    // `<arg/>` read as `<arg></arg>`: one shape for an element, whatever
    // its content.
    reader.config_mut().expand_empty_elements = true;
    let mut cursor = Cursor { reader };
    cursor.protocol().map_err(|why| Refused {
        offset: cursor.reader.buffer_position(),
        why,
    })
}

/// What one element's content is read as.
enum Content<'a> {
    /// A child element begins.
    Element(BytesStart<'a>),
    /// The element ends.
    End,
}

/// The reader, at where it has come to.
struct Cursor<'a> {
    reader: Reader<&'a [u8]>,
}

impl<'a> Cursor<'a> {
    /// The next event of an element whose content is elements: the next
    /// child, or the element's end; comments and white space between them
    /// passed over.
    fn next_element(&mut self, within: &'static str) -> Result<Content<'a>, Invalid> {
        loop {
            match self.reader.read_event().map_err(Invalid::Malformed)? {
                Event::Start(start) => return Ok(Content::Element(start)),
                Event::End(_) => return Ok(Content::End),
                Event::Comment(_) => {}
                Event::Text(text) if text.iter().all(u8::is_ascii_whitespace) => {}
                Event::Eof => return Err(Invalid::Unclosed { within }),
                _ => return Err(Invalid::Text { within }),
            }
        }
    }

    /// The text of an element whose content is text, up to its end: its
    /// references resolved, its comments left out.
    fn text(&mut self, within: &'static str) -> Result<String, Invalid> {
        let mut text = String::new();
        loop {
            match self.reader.read_event().map_err(Invalid::Malformed)? {
                Event::Text(piece) => text.push_str(&decoded(piece.xml10_content())?),
                Event::CData(piece) => text.push_str(&decoded(piece.decode())?),
                Event::GeneralRef(reference) => text.push_str(&resolved(&reference)?),
                Event::Comment(_) => {}
                Event::End(_) => return carried(text, within),
                Event::Start(start) => {
                    return Err(Invalid::Element {
                        element: String::from_utf8_lossy(start.name().into_inner()).into_owned(),
                        within,
                    });
                }
                Event::Eof => return Err(Invalid::Unclosed { within }),
                _ => return Err(Invalid::Text { within }),
            }
        }
    }

    /// The document: its declaration, comments and type before the
    /// `<protocol>`, and nothing but comments and white space after it.
    fn protocol(&mut self) -> Result<Protocol, Invalid> {
        let start = loop {
            match self.reader.read_event().map_err(Invalid::Malformed)? {
                Event::Decl(_) | Event::DocType(_) | Event::Comment(_) => {}
                Event::Text(text) if text.iter().all(u8::is_ascii_whitespace) => {}
                Event::Start(start) if start.name().into_inner() == b"protocol" => break start,
                _ => return Err(Invalid::NoProtocol),
            }
        };
        let mut attributes = Attributes::of(&start, "protocol", &["name"])?;
        let mut protocol = Protocol {
            name: attributes.name("name")?,
            copyright: None,
            description: None,
            interfaces: Vec::new(),
        };
        while let Content::Element(child) = self.next_element("protocol")? {
            match child.name().into_inner() {
                b"copyright" => {
                    Attributes::of(&child, "copyright", &[])?;
                    let text = self.text("copyright")?;
                    once(&mut protocol.copyright, text, "copyright", "protocol")?;
                }
                b"description" => {
                    let description = self.description(&child)?;
                    once(
                        &mut protocol.description,
                        description,
                        "description",
                        "protocol",
                    )?;
                }
                b"interface" => {
                    let interface = self.interface(&child)?;
                    unique(
                        &protocol.interfaces,
                        &interface.name,
                        |known| &known.name,
                        "interface",
                    )?;
                    protocol.interfaces.push(interface);
                }
                other => return Err(unexpected(other, "protocol")),
            }
        }
        loop {
            match self.reader.read_event().map_err(Invalid::Malformed)? {
                Event::Eof => break,
                Event::Comment(_) => {}
                Event::Text(text) if text.iter().all(u8::is_ascii_whitespace) => {}
                _ => return Err(Invalid::Text { within: "protocol" }),
            }
        }
        if protocol.interfaces.is_empty() {
            return Err(Invalid::Lacking {
                element: "interface",
                within: "protocol",
            });
        }
        Ok(protocol)
    }

    fn description(&mut self, start: &BytesStart<'_>) -> Result<Description, Invalid> {
        let mut attributes = Attributes::of(start, "description", &["summary"])?;
        let summary = attributes.required("summary")?;
        Ok(Description {
            summary: one_line(&summary),
            text: self.text("description")?,
        })
    }

    fn interface(&mut self, start: &BytesStart<'_>) -> Result<Interface, Invalid> {
        let mut attributes = Attributes::of(start, "interface", &["name", "version", "frozen"])?;
        let mut interface = Interface {
            name: interface_name(attributes.name("name")?)?,
            version: attributes.version("version")?.ok_or(Invalid::Missing {
                attribute: "version",
                element: "interface",
            })?,
            frozen: attributes.truth("frozen")?,
            description: None,
            requests: Vec::new(),
            events: Vec::new(),
            enumerations: Vec::new(),
        };
        while let Content::Element(child) = self.next_element("interface")? {
            match child.name().into_inner() {
                b"description" => {
                    let description = self.description(&child)?;
                    once(
                        &mut interface.description,
                        description,
                        "description",
                        "interface",
                    )?;
                }
                b"request" => {
                    let request = self.message(&child, "request", interface.version)?;
                    unique(
                        &interface.requests,
                        &request.name,
                        |known| &known.name,
                        "request",
                    )?;
                    interface.requests.push(request);
                }
                b"event" => {
                    let event = self.message(&child, "event", interface.version)?;
                    unique(&interface.events, &event.name, |known| &known.name, "event")?;
                    interface.events.push(event);
                }
                b"enum" => {
                    let enumeration = self.enumeration(&child, interface.version)?;
                    unique(
                        &interface.enumerations,
                        &enumeration.name,
                        |known| &known.name,
                        "enum",
                    )?;
                    interface.enumerations.push(enumeration);
                }
                other => return Err(unexpected(other, "interface")),
            }
        }
        Ok(interface)
    }

    fn message(
        &mut self,
        start: &BytesStart<'_>,
        element: &'static str,
        version: u32,
    ) -> Result<Message, Invalid> {
        let mut attributes = Attributes::of(
            start,
            element,
            &["name", "type", "since", "deprecated-since"],
        )?;
        let destructor = match attributes.optional("type").as_deref() {
            None => false,
            Some("destructor") => true,
            Some(other) => {
                return Err(Invalid::Value {
                    attribute: "type",
                    element,
                    value: other.to_owned(),
                    takes: "destructor",
                });
            }
        };
        let mut message = Message {
            name: attributes.name("name")?,
            destructor,
            since: attributes.version("since")?.unwrap_or(1),
            deprecated_since: attributes.version("deprecated-since")?,
            description: None,
            arguments: Vec::new(),
        };
        versions(message.since, message.deprecated_since, version, element)?;
        while let Content::Element(child) = self.next_element(element)? {
            match child.name().into_inner() {
                b"description" => {
                    let description = self.description(&child)?;
                    once(
                        &mut message.description,
                        description,
                        "description",
                        element,
                    )?;
                }
                b"arg" => {
                    let argument = self.argument(&child)?;
                    unique(
                        &message.arguments,
                        &argument.name,
                        |known| &known.name,
                        "arg",
                    )?;
                    message.arguments.push(argument);
                }
                other => return Err(unexpected(other, element)),
            }
        }
        Ok(message)
    }

    fn argument(&mut self, start: &BytesStart<'_>) -> Result<Argument, Invalid> {
        let mut attributes = Attributes::of(
            start,
            "arg",
            &["name", "type", "summary", "interface", "allow-null", "enum"],
        )?;
        let name = attributes.name("name")?;
        let word = attributes.required("type")?;
        let kind = Kind::named(&word).ok_or_else(|| Invalid::Value {
            attribute: "type",
            element: "arg",
            value: word.clone(),
            takes: "int, uint, fixed, string, object, new_id, array or fd",
        })?;
        let interface = match attributes.optional("interface") {
            Some(interface) if matches!(kind, Kind::Object | Kind::NewId) => {
                Some(identifier(interface, "interface", "arg")?)
            }
            Some(interface) => {
                return Err(Invalid::Value {
                    attribute: "interface",
                    element: "arg",
                    value: interface,
                    takes: "said of an object or a new_id alone",
                });
            }
            None => None,
        };
        let nullable = attributes.truth("allow-null")?;
        if nullable && !kind.nullable() {
            return Err(Invalid::Value {
                attribute: "allow-null",
                element: "arg",
                value: "true".to_owned(),
                takes: "said of a string or an object alone",
            });
        }
        let enumeration = match attributes.optional("enum") {
            Some(reference) if matches!(kind, Kind::Int | Kind::Uint) => {
                Some(enumeration_reference(reference)?)
            }
            Some(reference) => {
                return Err(Invalid::Value {
                    attribute: "enum",
                    element: "arg",
                    value: reference,
                    takes: "said of an int or a uint alone",
                });
            }
            None => None,
        };
        let mut argument = Argument {
            name,
            kind,
            interface,
            summary: attributes
                .optional("summary")
                .map(|summary| one_line(&summary)),
            description: None,
            nullable,
            enumeration,
        };
        while let Content::Element(child) = self.next_element("arg")? {
            match child.name().into_inner() {
                b"description" => {
                    let description = self.description(&child)?;
                    once(&mut argument.description, description, "description", "arg")?;
                }
                other => return Err(unexpected(other, "arg")),
            }
        }
        Ok(argument)
    }

    fn enumeration(
        &mut self,
        start: &BytesStart<'_>,
        version: u32,
    ) -> Result<Enumeration, Invalid> {
        let mut attributes = Attributes::of(start, "enum", &["name", "since", "bitfield"])?;
        let mut enumeration = Enumeration {
            name: attributes.name("name")?,
            since: attributes.version("since")?.unwrap_or(1),
            bitfield: attributes.truth("bitfield")?,
            description: None,
            entries: Vec::new(),
        };
        versions(enumeration.since, None, version, "enum")?;
        while let Content::Element(child) = self.next_element("enum")? {
            match child.name().into_inner() {
                b"description" => {
                    let description = self.description(&child)?;
                    once(
                        &mut enumeration.description,
                        description,
                        "description",
                        "enum",
                    )?;
                }
                b"entry" => {
                    let entry = self.entry(&child, version)?;
                    unique(
                        &enumeration.entries,
                        &entry.name,
                        |known| &known.name,
                        "entry",
                    )?;
                    enumeration.entries.push(entry);
                }
                other => return Err(unexpected(other, "enum")),
            }
        }
        Ok(enumeration)
    }

    fn entry(&mut self, start: &BytesStart<'_>, version: u32) -> Result<Entry, Invalid> {
        let mut attributes = Attributes::of(
            start,
            "entry",
            &["name", "value", "summary", "since", "deprecated-since"],
        )?;
        let name = attributes.required("name")?;
        if !name
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            return Err(Invalid::Value {
                attribute: "name",
                element: "entry",
                value: name,
                takes: "a name of ASCII letters, digits and underscores, beginning with a letter or digit",
            });
        }
        let value = attributes.required("value")?;
        let mut entry = Entry {
            hexadecimal: value.starts_with("0x"),
            name,
            value: number(&value).ok_or(Invalid::Value {
                attribute: "value",
                element: "entry",
                value: value.clone(),
                takes: "a 32-bit number, in decimal or after 0x in hexadecimal",
            })?,
            since: attributes.version("since")?.unwrap_or(1),
            deprecated_since: attributes.version("deprecated-since")?,
            summary: attributes
                .optional("summary")
                .map(|summary| one_line(&summary)),
            description: None,
        };
        versions(entry.since, entry.deprecated_since, version, "entry")?;
        while let Content::Element(child) = self.next_element("entry")? {
            match child.name().into_inner() {
                b"description" => {
                    let description = self.description(&child)?;
                    once(&mut entry.description, description, "description", "entry")?;
                }
                other => return Err(unexpected(other, "entry")),
            }
        }
        Ok(entry)
    }
}

/// An element's attributes, each taken once by name; one the element does
/// not have refused as they are gathered. One given twice is no
/// well-formed XML, which quick-xml's checks of the attributes refuse.
struct Attributes {
    element: &'static str,
    values: Vec<(&'static str, String)>,
}

impl Attributes {
    fn of(
        start: &BytesStart<'_>,
        element: &'static str,
        allowed: &[&'static str],
    ) -> Result<Self, Invalid> {
        let mut values: Vec<(&'static str, String)> = Vec::new();
        for attribute in start.attributes() {
            let attribute = attribute.map_err(|error| Invalid::Malformed(error.into()))?;
            let key = attribute.key.into_inner();
            let Some(name) = allowed.iter().find(|name| name.as_bytes() == key) else {
                return Err(Invalid::Attribute {
                    attribute: String::from_utf8_lossy(key).into_owned(),
                    element,
                });
            };
            values.push((name, carried(value(&attribute)?, element)?));
        }
        Ok(Self { element, values })
    }

    fn optional(&mut self, attribute: &'static str) -> Option<String> {
        self.values
            .iter()
            .position(|(name, _)| *name == attribute)
            .map(|at| self.values.swap_remove(at).1)
    }

    fn required(&mut self, attribute: &'static str) -> Result<String, Invalid> {
        self.optional(attribute).ok_or(Invalid::Missing {
            attribute,
            element: self.element,
        })
    }

    /// A required name, an identifier.
    fn name(&mut self, attribute: &'static str) -> Result<String, Invalid> {
        let name = self.required(attribute)?;
        identifier(name, attribute, self.element)
    }

    /// A version: a number from 1.
    fn version(&mut self, attribute: &'static str) -> Result<Option<u32>, Invalid> {
        let element = self.element;
        self.optional(attribute)
            .map(|value| match value.parse::<u32>() {
                Ok(version) if version >= 1 && !value.starts_with(['+', '0']) => Ok(version),
                _ => Err(Invalid::Value {
                    attribute,
                    element,
                    value,
                    takes: "a version, a decimal number from 1",
                }),
            })
            .transpose()
    }

    /// A truth value, false where it is not said.
    fn truth(&mut self, attribute: &'static str) -> Result<bool, Invalid> {
        let element = self.element;
        match self.optional(attribute).as_deref() {
            None | Some("false") => Ok(false),
            Some("true") => Ok(true),
            Some(other) => Err(Invalid::Value {
                attribute,
                element,
                value: other.to_owned(),
                takes: "true or false",
            }),
        }
    }
}

/// An attribute's value, its references resolved and its white space
/// normalised as XML 1.0 says.
fn value(attribute: &Attribute<'_>) -> Result<String, Invalid> {
    attribute
        .normalized_value(quick_xml::XmlVersion::Implicit1_0)
        .map(Cow::into_owned)
        .map_err(Invalid::Malformed)
}

/// `text`, where generated Rust can carry each of its characters: no
/// control character but a tab and a line feed, and none of Unicode's
/// controls of the direction of text.
fn carried(text: String, within: &'static str) -> Result<String, Invalid> {
    match text.chars().find(|character| {
        (character.is_control() && !matches!(character, '\t' | '\n'))
            || matches!(character, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    }) {
        Some(character) => Err(Invalid::Character {
            code: u32::from(character),
            within,
        }),
        None => Ok(text),
    }
}

fn decoded(
    text: Result<Cow<'_, str>, quick_xml::encoding::EncodingError>,
) -> Result<Cow<'_, str>, Invalid> {
    text.map_err(|error| Invalid::Malformed(error.into()))
}

/// The text a reference in content stands for: a character reference, or
/// one of XML's five predefined entities.
fn resolved(reference: &BytesRef<'_>) -> Result<String, Invalid> {
    let name = decoded(reference.decode())?.into_owned();
    if let Ok(Some(character)) = reference.resolve_char_ref() {
        return Ok(character.to_string());
    }
    quick_xml::escape::resolve_predefined_entity(&name)
        .map(str::to_owned)
        .ok_or(Invalid::Reference(name))
}

/// The name, where it is an identifier: an ASCII letter, then ASCII
/// letters, digits and underscores. A leading underscore is refused: no
/// protocol has one, and `_1` would leave its Rust name no letter to begin
/// with.
fn identifier(
    name: String,
    attribute: &'static str,
    element: &'static str,
) -> Result<String, Invalid> {
    let mut bytes = name.bytes();
    if bytes.next().is_some_and(|byte| byte.is_ascii_alphabetic())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        Ok(name)
    } else {
        Err(Invalid::Value {
            attribute,
            element,
            value: name,
            takes: "an identifier of ASCII letters, digits and underscores, beginning with a letter",
        })
    }
}

/// The versions an element of an interface of `version` is given, where
/// they fit it: `since` no higher than `version`, and `deprecated` above
/// `since` and no higher than `version` -- the generated code would
/// otherwise name a version no object of the interface has.
fn versions(
    since: u32,
    deprecated: Option<u32>,
    version: u32,
    element: &'static str,
) -> Result<(), Invalid> {
    if since > version {
        return Err(Invalid::Value {
            attribute: "since",
            element,
            value: since.to_string(),
            takes: "a version no higher than the interface's",
        });
    }
    match deprecated {
        Some(deprecated) if deprecated <= since || deprecated > version => Err(Invalid::Value {
            attribute: "deprecated-since",
            element,
            value: deprecated.to_string(),
            takes: "a version above since and no higher than the interface's",
        }),
        _ => Ok(()),
    }
}

/// The name of an interface: an identifier that is no Rust keyword, as it
/// names the interface's module and file.
fn interface_name(name: String) -> Result<String, Invalid> {
    if crate::naming::is_keyword(&name) {
        return Err(Invalid::Value {
            attribute: "name",
            element: "interface",
            value: name,
            takes: "an identifier that is no Rust keyword, as it names a module",
        });
    }
    Ok(name)
}

/// `name`, where no item of `items` has it yet: a second request, event,
/// enumeration, entry, argument or interface of one name would be a
/// second item of one name in the generated code.
fn unique<T>(
    items: &[T],
    name: &str,
    named: impl Fn(&T) -> &str,
    element: &'static str,
) -> Result<(), Invalid> {
    if items.iter().any(|item| named(item) == name) {
        return Err(Invalid::Named {
            element,
            name: name.to_owned(),
        });
    }
    Ok(())
}

/// An `enum` attribute: an enumeration's name, or an interface's and the
/// enumeration's joined by a dot.
fn enumeration_reference(reference: String) -> Result<String, Invalid> {
    let well_formed = match reference.split_once('.') {
        Some((interface, enumeration)) => {
            identifier(interface.to_owned(), "enum", "arg").is_ok()
                && identifier(enumeration.to_owned(), "enum", "arg").is_ok()
        }
        None => identifier(reference.clone(), "enum", "arg").is_ok(),
    };
    if well_formed {
        Ok(reference)
    } else {
        Err(Invalid::Value {
            attribute: "enum",
            element: "arg",
            value: reference,
            takes: "an enumeration's name, after its interface's and a dot where it is another's",
        })
    }
}

/// A number as an entry's value is written: decimal, or hexadecimal after
/// `0x`.
fn number(text: &str) -> Option<u32> {
    let (digits, radix) = match text.strip_prefix("0x") {
        Some(digits) => (digits, 16),
        None => (text, 10),
    };
    if digits.is_empty() || !digits.chars().all(|character| character.is_digit(radix)) {
        return None;
    }
    u32::from_str_radix(digits, radix).ok()
}

/// A summary on one line: its runs of white space made one space.
fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// `value` in `slot`, which held none yet.
fn once<T>(
    slot: &mut Option<T>,
    value: T,
    element: &'static str,
    within: &'static str,
) -> Result<(), Invalid> {
    if slot.is_some() {
        return Err(Invalid::Twice { element, within });
    }
    *slot = Some(value);
    Ok(())
}

fn unexpected(element: &[u8], within: &'static str) -> Invalid {
    Invalid::Element {
        element: String::from_utf8_lossy(element).into_owned(),
        within,
    }
}
