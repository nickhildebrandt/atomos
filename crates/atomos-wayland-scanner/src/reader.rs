// SPDX-License-Identifier: Apache-2.0

//! Follows `wayland-scanner`: `src/parse.rs`; `wayland`:
//! `protocol/wayland.dtd`, `src/scanner.c`; rewritten to refuse what it does
//! not read instead of panicking or passing over it, and to read the XML
//! through atomos-xml, the one XML reader of atomos.
//!
//! A protocol's XML read into its [`Protocol`]: [`read`].
//!
//! The grammar is `wayland.dtd`'s, held whole: each element's content in
//! the DTD's order and multiplicity -- a `<description>` before what it
//! describes, an `<interface>` holding a request, an event or an
//! enumeration -- and only the elements and attributes the DTD gives the
//! element they are in. What libwayland's own scanner (wayland 1.26.0,
//! `src/scanner.c`, the reference tool of the grammar's owner) refuses is
//! refused too: a `destroy` that is no destructor, an empty enumeration, a
//! set of flags an `int` takes, `frozen` on a version other than 1, a
//! version past 2^31 - 1, a value with a leading zero, which C would read
//! as octal; and what it only warns of, a `since` lower than the one before
//! it, and a second `new_id` in one message, whose code it does not write.
//! Each is a refusal of its own ([`Invalid`]) and a row of the tests' table
//! of the reference tool's rules. A value that is not one -- a version that
//! is no number, a name that is no identifier, `allow-null` on a kind that
//! cannot be null -- and text where only elements go are refused, never
//! passed over: a newer release of the XML that says something new is a
//! failure to read and look at, never code generated as if it had not said
//! it. A name is an ASCII identifier, so nothing the XML says can become
//! anything but a name in the generated code; and two names of one scope
//! the generated code would write as one identifier -- `ab` and `AB`, an
//! enumeration named as an item its module already has -- are refused, so
//! that what is read is what compiles.
//!
//! Every refusal names the file, the line and the column of the element it
//! was found at -- the place atomos-xml computes -- and the element's path
//! from the document's root, each element by its name.
//!
//! The text of a description and of the copyright is kept as written, its
//! character and entity references resolved; what it becomes in Rust's
//! documentation is [`crate::documentation`]'s.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use atomos_text_location::Location;
use atomos_xml::{Bounds, Spaces};

use crate::enumerations::{flag, variant};
use crate::naming::{camel, snake, upper};
use crate::protocol::{
    Argument, Description, Entry, Enumeration, Interface, Kind, Message, Protocol,
};
use crate::tree::imported;

/// The most bytes a protocol's XML may hold: `wayland.xml`, the largest,
/// holds 140 KiB.
pub const MOST_BYTES: usize = 4 << 20;

/// The highest version, `since` or `deprecated-since` a protocol may say:
/// libwayland's scanner reads each as a C `int` (`strtouint`, which refuses
/// what is past `INT_MAX`).
const HIGHEST_VERSION: u32 = 0x7fff_ffff;

/// What a protocol's XML may make its reader hold. The DTD nests five
/// elements deep (`protocol`, `interface`, `request`, `arg`,
/// `description`) and gives an element six attributes at most (`arg`'s);
/// the bounds leave room past both, so that an element or an attribute the
/// DTD does not give is refused by name. No namespace is declared.
const BOUNDS: Bounds = Bounds {
    bytes: MOST_BYTES,
    depth: 8,
    elements: 1 << 18,
    attributes: 8,
    declarations: 0,
    text: MOST_BYTES,
    namespaces: 0,
    definitions: 0,
};

atomos_error::error! {
    /// Why a protocol's XML was refused: the file, where in it, the path of
    /// the element it was found at, and what was wrong there. Said as a
    /// compiler says a fault: `protocols/p.xml:3:5: in /protocol[@name='p']`,
    /// then what.
    #[error("{file}:{}:{}: in {within}", at.line(), at.column())]
    #[derive(Debug)]
    pub struct Refused {
        /// The XML's file, as the caller named it.
        pub file: String,
        /// Where in it: the start of the element, or the place the XML stopped
        /// being well-formed.
        pub at: Location,
        /// The element's path from the root, each element by its name where it
        /// has one: `/protocol[@name='p']/interface[@name='i']`.
        pub within: String,
        /// What was wrong there: boxed, as a refusal of the XML itself
        /// carries atomos-xml's, which is large.
        #[source]
        pub why: Box<Invalid>,
    }
}

atomos_error::error! {
    /// What was wrong with a protocol's XML.
    #[derive(Debug)]
    pub enum Invalid {
        /// What atomos's XML reader refuses: no well-formed XML, or XML past
        /// [`MOST_BYTES`] or another of its bounds, or what it does not read.
        #[error(transparent)]
        Malformed(atomos_xml::Refused),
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
        /// The document's element is not `<protocol>`.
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
        /// An element after one the DTD puts after it: a `<description>`
        /// after a request, a `<copyright>` after an interface.
        #[error("a <{element}> after <{after}> inside <{within}>, where the DTD puts it before")]
        Order {
            /// The element out of its place.
            element: &'static str,
            /// The element it was found after.
            after: String,
            /// The element both are in.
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
        /// A name that becomes in the generated code what another name of its
        /// scope became -- `ab` and `AB` both `AB_INTERFACE`, `set_size` and
        /// `setSize` both `SetSize` -- or what the code imports, which would
        /// be two items of one name.
        #[error("<{element}> {name} is {written} in the generated code, as {other} is")]
        Clash {
            /// The element.
            element: &'static str,
            /// Its name.
            name: String,
            /// What both become.
            written: String,
            /// The other whose it is.
            other: String,
        },
        /// An element the DTD asks for is not there: a protocol of no
        /// interface, an interface of no request, event or enumeration.
        #[error("<{within}> has no {element}")]
        Lacking {
            /// What is asked for.
            element: &'static str,
            /// The element it is missing from.
            within: &'static str,
        },
        /// An enumeration of no value: libwayland's "enumeration was empty".
        #[error("the enumeration {name} has no <entry>")]
        Empty {
            /// The enumeration.
            name: String,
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
        /// A message named `destroy` that is no destructor: every C binding
        /// would take it for one, and the object would stay.
        #[error("the {element} destroy is no destructor (type=\"destructor\")")]
        Destroy {
            /// `request` or `event`.
            element: &'static str,
        },
        /// `frozen` on an interface whose version is not 1: no version after a
        /// frozen one is made, so it is the first.
        #[error("the interface is frozen at version {version}, and a frozen interface is at version 1")]
        Frozen {
            /// The interface's version.
            version: u32,
        },
        /// A `since` lower than the one of the message, or the value, before
        /// it: what an interface gains comes after what it had.
        #[error("<{element}> since {since} comes after one since {before}")]
        Since {
            /// The element.
            element: &'static str,
            /// Its `since`.
            since: u32,
            /// The `since` before it.
            before: u32,
        },
        /// A message that makes two objects: its code would make one, of the
        /// one interface either names.
        #[error("the {element} makes a second object, {argument}; a message makes one at most")]
        Makes {
            /// `request` or `event`.
            element: &'static str,
            /// The second `new_id` argument.
            argument: String,
        },
        /// A second value of one number in an enumeration: a value read could
        /// be either, and a flag the other.
        #[error("the value {value} of {name} is {earlier}'s already")]
        Valued {
            /// The entry.
            name: String,
            /// Its value.
            value: u32,
            /// The entry before it of the same value.
            earlier: String,
        },
        /// A message past the 65,536 an interface numbers of its kind: an
        /// opcode is 16 bits on the wire and in the generated code.
        #[error("a <{element}> past the 65,536 an interface numbers: an opcode is 16 bits")]
        Opcodes {
            /// The element: `request` or `event`.
            element: &'static str,
        },
        /// An `int` argument that takes a set of flags: a bit pattern is
        /// unsigned.
        #[error("the int argument {argument} takes the set of flags {enumeration}, which a uint takes")]
        Signed {
            /// The argument.
            argument: String,
            /// The enumeration.
            enumeration: String,
        },
    }
}

/// The namespaces a protocol's XML is read in: none. A name in any other
/// is no name the DTD gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Space {
    /// No namespace: the DTD's names.
    None,
    /// Any namespace: no name of the DTD's.
    Other,
}

impl Spaces for Space {
    fn named(namespace: Option<&[u8]>) -> Self {
        if namespace.is_some() {
            Self::Other
        } else {
            Self::None
        }
    }
}

type Element = atomos_xml::Element<Space>;

/// Reads a protocol's XML, the text of `file`.
///
/// # Errors
///
/// [`Refused`] for a text past [`MOST_BYTES`], for XML that is not
/// well-formed, and for anything `wayland.dtd` does not allow, libwayland's
/// scanner refuses, or an attribute does not take; at the line and column
/// where it was found, in the element it was found in.
pub fn read(text: &str, file: &str) -> Result<Protocol, Refused> {
    let root: Element = atomos_xml::read(text.as_bytes(), &BOUNDS).map_err(|error| Refused {
        file: file.to_owned(),
        at: error.at,
        within: "/".to_owned(),
        why: Box::new(Invalid::Malformed(error.why)),
    })?;
    let reader = Reader {
        file,
        signed: RefCell::new(Vec::new()),
    };
    let protocol = reader.protocol(&root)?;
    reader.flags(&protocol)?;
    Ok(protocol)
}

/// Where the reader is: an element's place and its path.
#[derive(Debug, Clone)]
struct Place {
    at: Location,
    path: String,
}

impl Place {
    /// The place of `element`, inside `parent`'s, by `name` where it has
    /// one that is an identifier.
    fn of(parent: Option<&Self>, element: &Element, name: Option<&str>) -> Self {
        let mut path = parent.map_or_else(String::new, |parent| parent.path.clone());
        path.push('/');
        path.push_str(&element.name);
        if let Some(name) = name.filter(|name| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        }) {
            path.push_str("[@name='");
            path.push_str(name);
            path.push_str("']");
        }
        Self {
            at: element.at,
            path,
        }
    }
}

/// An `int` argument that names an enumeration, to be held to it once
/// every enumeration of the protocol is known: where it is, its
/// interface, its name and the enumeration's reference.
struct SignedUse {
    place: Place,
    interface: String,
    argument: String,
    reference: String,
}

/// The reader, over one file.
struct Reader<'a> {
    file: &'a str,
    /// The `int` arguments that name an enumeration, held to it once the
    /// whole protocol is read.
    signed: RefCell<Vec<SignedUse>>,
}

/// An element's content, read in the DTD's order: the elements it may
/// hold once, in their order and each where it is, and then the ones it
/// may hold any number of times.
struct Content<'e> {
    singles: Vec<Option<&'e Element>>,
    repeated: Vec<&'e Element>,
}

impl Reader<'_> {
    fn refused(&self, place: &Place, why: Invalid) -> Refused {
        Refused {
            file: self.file.to_owned(),
            at: place.at,
            within: place.path.clone(),
            why: Box::new(why),
        }
    }

    /// The content of `element`, named `within`, at `place`: `singles`,
    /// each at most once and in that order, then any of `repeated`, in any
    /// order -- `(singles?, (repeated)*)`, the shape of every element of
    /// the DTD's but the two of text. Text between them, other than white
    /// space, is refused.
    fn content<'e>(
        &self,
        element: &'e Element,
        within: &'static str,
        place: &Place,
        singles: &[&'static str],
        repeated: &[&'static str],
    ) -> Result<Content<'e>, Refused> {
        if !element.text.chars().all(is_white) {
            return Err(self.refused(place, Invalid::Text { within }));
        }
        let mut content = Content {
            singles: vec![None; singles.len()],
            repeated: Vec::new(),
        };
        // How far the content has come: the index of the next single it may
        // hold, or past them all once a repeated one is held.
        let mut reached = 0;
        let mut last: Option<&str> = None;
        for child in &element.children {
            let here = Place::of(Some(place), child, child.attribute("name"));
            let name = child.name.as_str();
            if child.space != Space::None {
                return Err(self.refused(
                    &here,
                    Invalid::Element {
                        element: name.to_owned(),
                        within,
                    },
                ));
            }
            if let Some(at) = singles.iter().position(|single| *single == name) {
                if content.singles[at].is_some() {
                    return Err(self.refused(
                        &here,
                        Invalid::Twice {
                            element: singles[at],
                            within,
                        },
                    ));
                }
                if at < reached {
                    return Err(self.refused(
                        &here,
                        Invalid::Order {
                            element: singles[at],
                            after: last.unwrap_or_default().to_owned(),
                            within,
                        },
                    ));
                }
                content.singles[at] = Some(child);
                reached = at + 1;
            } else if repeated.contains(&name) {
                content.repeated.push(child);
                reached = singles.len();
            } else {
                return Err(self.refused(
                    &here,
                    Invalid::Element {
                        element: name.to_owned(),
                        within,
                    },
                ));
            }
            last = Some(name);
        }
        Ok(content)
    }

    /// The text of an element whose content is text: no element inside it.
    fn text(
        &self,
        element: &Element,
        within: &'static str,
        place: &Place,
    ) -> Result<String, Refused> {
        if let Some(child) = element.children.first() {
            return Err(self.refused(
                &Place::of(Some(place), child, None),
                Invalid::Element {
                    element: child.name.clone(),
                    within,
                },
            ));
        }
        carried(element.text.clone(), within).map_err(|why| self.refused(place, why))
    }

    fn attributes<'e>(
        &self,
        element: &'e Element,
        within: &'static str,
        place: &Place,
        allowed: &[&'static str],
    ) -> Result<Attributes<'e>, Refused> {
        for attribute in &element.attributes {
            if attribute.space != Space::None || !allowed.contains(&attribute.name.as_str()) {
                return Err(self.refused(
                    place,
                    Invalid::Attribute {
                        attribute: attribute.name.clone(),
                        element: within,
                    },
                ));
            }
            carried(attribute.value.clone(), within).map_err(|why| self.refused(place, why))?;
        }
        Ok(Attributes { element, within })
    }

    fn protocol(&self, root: &Element) -> Result<Protocol, Refused> {
        let place = Place::of(None, root, root.attribute("name"));
        if root.space != Space::None || root.name != "protocol" {
            return Err(self.refused(&place, Invalid::NoProtocol));
        }
        let attributes = self.attributes(root, "protocol", &place, &["name"])?;
        let name = attributes
            .name("name")
            .map_err(|why| self.refused(&place, why))?;
        let content = self.content(
            root,
            "protocol",
            &place,
            &["copyright", "description"],
            &["interface"],
        )?;
        let copyright = match content.singles[0] {
            Some(copyright) => {
                let here = Place::of(Some(&place), copyright, None);
                self.attributes(copyright, "copyright", &here, &[])?;
                Some(self.text(copyright, "copyright", &here)?)
            }
            None => None,
        };
        let description = content.singles[1]
            .map(|description| self.description(description, &place))
            .transpose()?;
        if content.repeated.is_empty() {
            return Err(self.refused(
                &place,
                Invalid::Lacking {
                    element: "<interface>",
                    within: "protocol",
                },
            ));
        }
        let mut names = Names::interfaces();
        let mut interfaces = Vec::with_capacity(content.repeated.len());
        for element in content.repeated {
            let here = Place::of(Some(&place), element, element.attribute("name"));
            let interface = self.interface(element, &here)?;
            names
                .add(
                    "interface",
                    &interface.name,
                    [
                        snake(&interface.name),
                        camel(&interface.name),
                        format!("{}_INTERFACE", upper(&interface.name)),
                    ],
                )
                .map_err(|why| self.refused(&here, why))?;
            interfaces.push(interface);
        }
        Ok(Protocol {
            name,
            copyright,
            description,
            interfaces,
        })
    }

    fn description(&self, element: &Element, parent: &Place) -> Result<Description, Refused> {
        let place = Place::of(Some(parent), element, None);
        let attributes = self.attributes(element, "description", &place, &["summary"])?;
        let summary = attributes
            .required("summary")
            .map_err(|why| self.refused(&place, why))?;
        Ok(Description {
            summary: one_line(summary),
            text: self.text(element, "description", &place)?,
        })
    }

    fn interface(&self, element: &Element, place: &Place) -> Result<Interface, Refused> {
        let attributes =
            self.attributes(element, "interface", place, &["name", "version", "frozen"])?;
        let refused = |why| self.refused(place, why);
        let name = attributes
            .name("name")
            .and_then(interface_name)
            .map_err(refused)?;
        let version = attributes
            .version("version")
            .map_err(refused)?
            .ok_or(Invalid::Missing {
                attribute: "version",
                element: "interface",
            })
            .map_err(refused)?;
        let frozen = attributes.truth("frozen").map_err(refused)?;
        if frozen && version != 1 {
            return Err(refused(Invalid::Frozen { version }));
        }
        let content = self.content(
            element,
            "interface",
            place,
            &["description"],
            &["request", "event", "enum"],
        )?;
        let description = content.singles[0]
            .map(|description| self.description(description, place))
            .transpose()?;
        if content.repeated.is_empty() {
            return Err(self.refused(
                place,
                Invalid::Lacking {
                    element: "<request>, <event> or <enum>",
                    within: "interface",
                },
            ));
        }
        let mut interface = Interface {
            name,
            version,
            frozen,
            description,
            requests: Vec::new(),
            events: Vec::new(),
            enumerations: Vec::new(),
        };
        let mut requests = Names::default();
        let mut events = Names::default();
        let mut enumerations = Names::items(&interface.name);
        // libwayland's scanner holds the requests and the events of an
        // interface to one order of `since`, as written.
        let mut since = 1;
        for child in content.repeated {
            let here = Place::of(Some(place), child, child.attribute("name"));
            match child.name.as_str() {
                "enum" => {
                    let enumeration = self.enumeration(child, &here, version)?;
                    enumerations
                        .add(
                            "enum",
                            &enumeration.name,
                            [snake(&enumeration.name), camel(&enumeration.name)],
                        )
                        .map_err(|why| self.refused(&here, why))?;
                    interface.enumerations.push(enumeration);
                }
                kind => {
                    let element = if kind == "request" {
                        "request"
                    } else {
                        "event"
                    };
                    let message = self.message(child, element, &here, &interface.name, version)?;
                    if message.since < since {
                        return Err(self.refused(
                            &here,
                            Invalid::Since {
                                element,
                                since: message.since,
                                before: since,
                            },
                        ));
                    }
                    since = message.since;
                    let (names, messages) = if element == "request" {
                        (&mut requests, &mut interface.requests)
                    } else {
                        (&mut events, &mut interface.events)
                    };
                    names
                        .add(element, &message.name, message_identifiers(&message.name))
                        .map_err(|why| self.refused(&here, why))?;
                    numbered(messages, message, element).map_err(|why| self.refused(&here, why))?;
                }
            }
        }
        Ok(interface)
    }

    fn message(
        &self,
        element: &Element,
        within: &'static str,
        place: &Place,
        interface: &str,
        version: u32,
    ) -> Result<Message, Refused> {
        let attributes = self.attributes(
            element,
            within,
            place,
            &["name", "type", "since", "deprecated-since"],
        )?;
        let refused = |why| self.refused(place, why);
        let destructor = match attributes.optional("type") {
            None => false,
            Some("destructor") => true,
            Some(other) => {
                return Err(refused(Invalid::Value {
                    attribute: "type",
                    element: within,
                    value: other.to_owned(),
                    takes: "destructor",
                }));
            }
        };
        let name = attributes.name("name").map_err(refused)?;
        if name == "destroy" && !destructor {
            return Err(refused(Invalid::Destroy { element: within }));
        }
        let since = attributes.version("since").map_err(refused)?.unwrap_or(1);
        let deprecated_since = attributes.version("deprecated-since").map_err(refused)?;
        versions(since, deprecated_since, version, within).map_err(refused)?;
        let content = self.content(element, within, place, &["description"], &["arg"])?;
        let description = content.singles[0]
            .map(|description| self.description(description, place))
            .transpose()?;
        let mut message = Message {
            name,
            destructor,
            since,
            deprecated_since,
            description,
            arguments: Vec::with_capacity(content.repeated.len()),
        };
        let mut names = Names::default();
        for child in content.repeated {
            let here = Place::of(Some(place), child, child.attribute("name"));
            let argument = self.argument(child, &here, interface)?;
            names
                .add("arg", &argument.name, [snake(&argument.name)])
                .map_err(|why| self.refused(&here, why))?;
            if argument.kind == Kind::NewId
                && message
                    .arguments
                    .iter()
                    .any(|earlier| earlier.kind == Kind::NewId)
            {
                return Err(self.refused(
                    &here,
                    Invalid::Makes {
                        element: within,
                        argument: argument.name,
                    },
                ));
            }
            message.arguments.push(argument);
        }
        Ok(message)
    }

    fn argument(
        &self,
        element: &Element,
        place: &Place,
        interface: &str,
    ) -> Result<Argument, Refused> {
        let attributes = self.attributes(
            element,
            "arg",
            place,
            &["name", "type", "summary", "interface", "allow-null", "enum"],
        )?;
        let refused = |why| self.refused(place, why);
        let name = attributes.name("name").map_err(refused)?;
        let word = attributes.required("type").map_err(refused)?;
        let kind = Kind::named(word)
            .ok_or_else(|| Invalid::Value {
                attribute: "type",
                element: "arg",
                value: word.to_owned(),
                takes: "int, uint, fixed, string, object, new_id, array or fd",
            })
            .map_err(refused)?;
        let named_interface = match attributes.optional("interface") {
            Some(named) if matches!(kind, Kind::Object | Kind::NewId) => {
                Some(identifier(named.to_owned(), "interface", "arg").map_err(refused)?)
            }
            Some(named) => {
                return Err(refused(Invalid::Value {
                    attribute: "interface",
                    element: "arg",
                    value: named.to_owned(),
                    takes: "said of an object or a new_id alone",
                }));
            }
            None => None,
        };
        let nullable = attributes.truth("allow-null").map_err(refused)?;
        if nullable && !kind.nullable() {
            return Err(refused(Invalid::Value {
                attribute: "allow-null",
                element: "arg",
                value: "true".to_owned(),
                takes: "said of a string or an object alone",
            }));
        }
        let enumeration = match attributes.optional("enum") {
            Some(reference) if matches!(kind, Kind::Int | Kind::Uint) => {
                Some(enumeration_reference(reference.to_owned()).map_err(refused)?)
            }
            Some(reference) => {
                return Err(refused(Invalid::Value {
                    attribute: "enum",
                    element: "arg",
                    value: reference.to_owned(),
                    takes: "said of an int or a uint alone",
                }));
            }
            None => None,
        };
        let summary = attributes.optional("summary").map(one_line);
        let content = self.content(element, "arg", place, &["description"], &[])?;
        let description = content.singles[0]
            .map(|description| self.description(description, place))
            .transpose()?;
        if kind == Kind::Int
            && let Some(reference) = &enumeration
        {
            self.signed.borrow_mut().push(SignedUse {
                place: place.clone(),
                interface: interface.to_owned(),
                argument: name.clone(),
                reference: reference.clone(),
            });
        }
        Ok(Argument {
            name,
            kind,
            interface: named_interface,
            summary,
            description,
            nullable,
            enumeration,
        })
    }

    fn enumeration(
        &self,
        element: &Element,
        place: &Place,
        version: u32,
    ) -> Result<Enumeration, Refused> {
        let attributes = self.attributes(element, "enum", place, &["name", "since", "bitfield"])?;
        let refused = |why| self.refused(place, why);
        let name = attributes.name("name").map_err(refused)?;
        let since = attributes.version("since").map_err(refused)?.unwrap_or(1);
        let bitfield = attributes.truth("bitfield").map_err(refused)?;
        versions(since, None, version, "enum").map_err(refused)?;
        let content = self.content(element, "enum", place, &["description"], &["entry"])?;
        let description = content.singles[0]
            .map(|description| self.description(description, place))
            .transpose()?;
        if content.repeated.is_empty() {
            return Err(refused(Invalid::Empty { name }));
        }
        let mut enumeration = Enumeration {
            name,
            since,
            bitfield,
            description,
            entries: Vec::with_capacity(content.repeated.len()),
        };
        let mut names = Names::default();
        let mut values: BTreeMap<u32, String> = BTreeMap::new();
        // libwayland's scanner holds an enumeration's values to one order
        // of `since`, as written.
        let mut before = 1;
        for child in content.repeated {
            let here = Place::of(Some(place), child, child.attribute("name"));
            let entry = self.entry(child, &here, version)?;
            let refused = |why| self.refused(&here, why);
            if entry.since < before {
                return Err(refused(Invalid::Since {
                    element: "entry",
                    since: entry.since,
                    before,
                }));
            }
            before = entry.since;
            names
                .add(
                    "entry",
                    &entry.name,
                    [
                        variant(&enumeration, &entry).to_string(),
                        flag(&enumeration, &entry).to_string(),
                    ],
                )
                .map_err(refused)?;
            if let Some(earlier) = values.get(&entry.value) {
                return Err(refused(Invalid::Valued {
                    name: entry.name,
                    value: entry.value,
                    earlier: earlier.clone(),
                }));
            }
            values.insert(entry.value, entry.name.clone());
            enumeration.entries.push(entry);
        }
        Ok(enumeration)
    }

    fn entry(&self, element: &Element, place: &Place, version: u32) -> Result<Entry, Refused> {
        let attributes = self.attributes(
            element,
            "entry",
            place,
            &["name", "value", "summary", "since", "deprecated-since"],
        )?;
        let refused = |why| self.refused(place, why);
        let name = attributes.required("name").map_err(refused)?;
        if !name
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            return Err(refused(Invalid::Value {
                attribute: "name",
                element: "entry",
                value: name.to_owned(),
                takes: "a name of ASCII letters, digits and underscores, beginning with a letter or digit",
            }));
        }
        let value = attributes.required("value").map_err(refused)?;
        let since = attributes.version("since").map_err(refused)?.unwrap_or(1);
        let deprecated_since = attributes.version("deprecated-since").map_err(refused)?;
        versions(since, deprecated_since, version, "entry").map_err(refused)?;
        let content = self.content(element, "entry", place, &["description"], &[])?;
        let description = content.singles[0]
            .map(|description| self.description(description, place))
            .transpose()?;
        Ok(Entry {
            hexadecimal: value.starts_with("0x"),
            name: name.to_owned(),
            value: number(value)
                .ok_or_else(|| Invalid::Value {
                    attribute: "value",
                    element: "entry",
                    value: value.to_owned(),
                    takes: "a 32-bit number, in decimal with no leading zero or after 0x in hexadecimal",
                })
                .map_err(refused)?,
            since,
            deprecated_since,
            summary: attributes.optional("summary").map(one_line),
            description,
        })
    }

    /// Each `int` argument that takes an enumeration of this protocol held
    /// to it: a set of flags is a `uint`'s (libwayland's scanner,
    /// `verify_arguments`). An enumeration of another protocol is
    /// resolved where the code is generated.
    fn flags(&self, protocol: &Protocol) -> Result<(), Refused> {
        for signed in self.signed.borrow().iter() {
            let (owner, name) = signed
                .reference
                .split_once('.')
                .unwrap_or((signed.interface.as_str(), signed.reference.as_str()));
            let bitfield = protocol
                .interfaces
                .iter()
                .filter(|interface| interface.name == owner)
                .flat_map(|interface| &interface.enumerations)
                .any(|enumeration| enumeration.name == name && enumeration.bitfield);
            if bitfield {
                return Err(self.refused(
                    &signed.place,
                    Invalid::Signed {
                        argument: signed.argument.clone(),
                        enumeration: signed.reference.clone(),
                    },
                ));
            }
        }
        Ok(())
    }
}

/// The names given so far in one scope -- an interface's requests, its
/// events, its enumerations, an enumeration's values, a message's
/// arguments, a protocol's interfaces -- and what each became in the
/// generated code: ordered sets, so that a name is looked up without a
/// walk of every one before it.
#[derive(Default)]
struct Names {
    /// The names, as written.
    given: BTreeSet<String>,
    /// What each became in the generated code, and whose it is.
    written: BTreeMap<String, String>,
}

impl Names {
    /// The names of a protocol's interfaces: none yet, and the anonymous
    /// interface's table, which the tables import from `wayland_backend`.
    fn interfaces() -> Self {
        let mut names = Self::default();
        names.written.insert(
            "ANONYMOUS_INTERFACE".to_owned(),
            "wayland_backend's anonymous interface".to_owned(),
        );
        names
    }

    /// The names of an interface's enumerations: none yet, and the other
    /// items of the interface's module an enumeration's type would be
    /// named as -- its messages' types, its own type and its imports.
    fn items(interface: &str) -> Self {
        let mut names = Self::default();
        names.written.extend(
            ["Request", "Event"]
                .into_iter()
                .chain(imported())
                .map(|item| (item.to_owned(), format!("the module's {item}"))),
        );
        names
            .written
            .insert(camel(interface), format!("interface {interface}'s type"));
        names
    }

    /// `name`, written as `written` in the generated code, where the scope
    /// has none of it yet: a second request, event, enumeration, entry,
    /// argument or interface of one name, or of one written, would be a
    /// second item of one name in the generated code.
    fn add(
        &mut self,
        element: &'static str,
        name: &str,
        written: impl IntoIterator<Item = String>,
    ) -> Result<(), Invalid> {
        if !self.given.insert(name.to_owned()) {
            return Err(Invalid::Named {
                element,
                name: name.to_owned(),
            });
        }
        for written in written {
            if let Some(other) = self.written.get(&written) {
                if other != name {
                    return Err(Invalid::Clash {
                        element,
                        name: name.to_owned(),
                        written,
                        other: other.clone(),
                    });
                }
            } else {
                self.written.insert(written, name.to_owned());
            }
        }
        Ok(())
    }
}

/// `message` added to `messages`, where an opcode is left for it: the wire
/// numbers an interface's requests, and apart from them its events, in 16
/// bits, and the generated code holds each opcode as a `u16`.
fn numbered(
    messages: &mut Vec<Message>,
    message: Message,
    element: &'static str,
) -> Result<(), Invalid> {
    if messages.len() > usize::from(u16::MAX) {
        return Err(Invalid::Opcodes { element });
    }
    messages.push(message);
    Ok(())
}

/// What a message's name becomes in the generated code: its method and
/// its reader's function, its variant, and its constants' stem.
fn message_identifiers(name: &str) -> [String; 3] {
    [snake(name), camel(name), upper(name)]
}

/// An element's attributes, each the DTD gives it; one it does not give
/// was refused when they were gathered, and one given twice is no
/// well-formed XML, which atomos-xml refuses.
struct Attributes<'e> {
    element: &'e Element,
    within: &'static str,
}

impl<'e> Attributes<'e> {
    fn optional(&self, attribute: &str) -> Option<&'e str> {
        self.element.attribute(attribute)
    }

    fn required(&self, attribute: &'static str) -> Result<&'e str, Invalid> {
        self.optional(attribute).ok_or(Invalid::Missing {
            attribute,
            element: self.within,
        })
    }

    /// A required name, an identifier.
    fn name(&self, attribute: &'static str) -> Result<String, Invalid> {
        let name = self.required(attribute)?;
        identifier(name.to_owned(), attribute, self.within)
    }

    /// A version: a decimal number from 1 to [`HIGHEST_VERSION`], with no
    /// sign and no leading zero.
    fn version(&self, attribute: &'static str) -> Result<Option<u32>, Invalid> {
        self.optional(attribute)
            .map(|value| match value.parse::<u32>() {
                Ok(version)
                    if (1..=HIGHEST_VERSION).contains(&version)
                        && !value.starts_with(['+', '0']) =>
                {
                    Ok(version)
                }
                _ => Err(Invalid::Value {
                    attribute,
                    element: self.within,
                    value: value.to_owned(),
                    takes: "a version, a decimal number from 1 to 2147483647",
                }),
            })
            .transpose()
    }

    /// A truth value, false where it is not said.
    fn truth(&self, attribute: &'static str) -> Result<bool, Invalid> {
        match self.optional(attribute) {
            None | Some("false") => Ok(false),
            Some("true") => Ok(true),
            Some(other) => Err(Invalid::Value {
                attribute,
                element: self.within,
                value: other.to_owned(),
                takes: "true or false",
            }),
        }
    }
}

/// Whether `character` is white space as XML says it.
fn is_white(character: char) -> bool {
    matches!(character, ' ' | '\t' | '\n' | '\r')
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

/// A number as an entry's value is written: decimal with no leading zero
/// -- libwayland's scanner copies the text into C, which reads `010` as
/// eight -- or hexadecimal after `0x`.
fn number(text: &str) -> Option<u32> {
    let (digits, radix) = match text.strip_prefix("0x") {
        Some(digits) => (digits, 16),
        None if text.len() > 1 && text.starts_with('0') => return None,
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
