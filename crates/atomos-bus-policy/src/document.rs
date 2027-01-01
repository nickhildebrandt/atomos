// SPDX-License-Identifier: Apache-2.0

//! One configuration file of the bus's, read: dbus-daemon(1)'s
//! "CONFIGURATION FILE" format, the subset the policy compiler takes
//! ([`super`]), by the one XML reader, `atomos-xml`.
//!
//! ```xml
//! <!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-BUS Bus Configuration 1.0//EN"
//!  "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
//! <busconfig>
//!   <policy user="root">
//!     <allow own="org.example.Service"/>
//!   </policy>
//!   <policy context="default">
//!     <allow send_destination="org.example.Service" send_interface="org.example.Service1"/>
//!     <deny receive_sender="org.example.Service" receive_type="signal"/>
//!   </policy>
//!   <include ignore_missing="yes">other.conf</include>
//!   <includedir>more.d</includedir>
//! </busconfig>
//! ```
//!
//! The document type a file declares by convention is taken, by its
//! external identifier or its name alone, never fetched; one with an
//! internal subset is refused, as `atomos-xml` refuses it. Everything is
//! read strictly, and refused at its element's line, with why: an element
//! or an attribute the format does not have where it stands, as
//! `dbus-daemon` refuses it -- a `<policy>` of no context or of two, a rule
//! of no attribute, or one that mixes `send_*`, `receive_*` and `own` --
//! a name its grammar refuses, and every form the compiler does not take
//! (the module above lists them, with their reasons).

use std::fmt;

use atomos_dbus::message::Kind;
use atomos_dbus::names::{BusName, ErrorName, InterfaceName, MemberName, ObjectPath};
use atomos_text_location::Location;
use atomos_xml::{Bounds, Element, Spaces};

use super::{Criteria, Names, Permission, Verdict};

/// What a file may make its reader hold: the largest of a Debian 13
/// system's, NetworkManager's, has 10 KiB and 150 elements; a file nests
/// three deep (`<busconfig>`, `<policy>`, `<allow>`), and a rule has at
/// most a handful of attributes. An element's text -- the whitespace
/// between its children counts, and so does a comment -- may be as long as
/// the file, so that a long `<policy>` or comment is never refused for
/// its length alone.
const BOUNDS: Bounds = Bounds {
    bytes: 1 << 20,
    depth: 3,
    elements: 1 << 14,
    attributes: 8,
    declarations: 4,
    text: 1 << 20,
};

/// The format's root element, and the document type it declares.
pub const ROOT: &str = "busconfig";

/// One file, read: its parts in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    /// What it says, in the order written.
    pub parts: Vec<Part>,
}

/// One part of a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    /// A `<policy>`: whose rules, and the rules.
    Policy {
        /// Whose.
        holder: Holder,
        /// Its rules, in order.
        rules: Vec<Stated>,
        /// Where it begins.
        at: Location,
    },
    /// An `<include>`: another file, read where it stands.
    Include {
        /// The file, as written: relative to the including file's
        /// directory, or absolute.
        path: String,
        /// Whether a file that is not there is passed over
        /// (`ignore_missing="yes"`).
        missing_passed: bool,
        /// Where it stands.
        at: Location,
    },
    /// An `<includedir>`: every `.conf` file of a directory, in the order
    /// of their names, read where it stands.
    Directory {
        /// The directory, as written.
        path: String,
        /// Where it stands.
        at: Location,
    },
    /// A `<limit>`: set aside ([`super::SetAside`]).
    Limit {
        /// The limit's name.
        name: String,
        /// Where it stands.
        at: Location,
    },
}

/// Whose rules a `<policy>` holds, as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Holder {
    /// Every connection's: `context="default"`.
    Default,
    /// A user's, by their name or their id: `user=`.
    User(String),
    /// A group's, by its name or its id: `group=`.
    Group(String),
}

/// One rule as a file states it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stated {
    /// Whether it allows or denies.
    pub verdict: Verdict,
    /// What it judges.
    pub permission: Permission,
    /// Where it stands.
    pub at: Location,
}

atomos_error::error! {
    /// Why a file is refused, and where.
    #[error("at {at}")]
    #[derive(Debug)]
    pub struct Malformed {
        /// Where.
        pub at: Location,
        /// Why.
        #[source]
        pub why: Why,
    }
}

atomos_error::error! {
    /// What a file is refused for.
    #[derive(Debug)]
    pub enum Why {
        /// It is no XML the reader takes.
        #[error("it is no XML document atomos reads")]
        Xml(#[source] atomos_xml::Invalid),
        /// Its root element is not `<busconfig>`.
        #[error("its root element is <{0}>, not <busconfig>")]
        Root(String),
        /// An element the format does not have where it stands.
        #[error("the element <{element}> is not allowed inside <{inside}>")]
        Element {
            /// The element.
            element: String,
            /// Where it stands.
            inside: &'static str,
        },
        /// An attribute the format does not have on its element.
        #[error("the attribute {attribute} is not one of <{element}>'s")]
        Attribute {
            /// The attribute.
            attribute: String,
            /// Its element.
            element: &'static str,
        },
        /// Text where the format has none.
        #[error("<{0}> holds no text")]
        Text(&'static str),
        /// A `<policy>` of no context or of more than one.
        #[error("a <policy> has exactly one of the attributes context, user, group and at_console")]
        Holder,
        /// A context other than `default` or `mandatory`.
        #[error("the context {0:?} is none: a <policy>'s context is \"default\" or \"mandatory\"")]
        Context(String),
        /// A user's or a group's name that is empty.
        #[error("a <policy>'s {0} names nobody")]
        Nobody(&'static str),
        /// A rule of no attribute.
        #[error("an <{0}> has at least one attribute")]
        Empty(&'static str),
        /// A rule whose attributes are of more than one kind, or two of one
        /// that exclude each other.
        #[error("an <{element}> cannot give both {first} and {second}")]
        Combined {
            /// The rule's element.
            element: &'static str,
            /// The first attribute.
            first: &'static str,
            /// The second.
            second: &'static str,
        },
        /// A rule of a member with neither an interface nor a path, which
        /// `dbus-daemon` refuses: not every message has an interface.
        #[error(
            "an <{element}> gives {attribute} without an interface or a path: not every message \
             has an interface"
        )]
        Memberless {
            /// The rule's element.
            element: &'static str,
            /// The member's attribute.
            attribute: &'static str,
        },
        /// A name its grammar refuses: the attribute named, never its
        /// value, nor under it.
        #[error("the {attribute} is no name a message can carry")]
        Name {
            /// The attribute.
            attribute: &'static str,
            /// Why, its text left out.
            #[source]
            source: Grammar,
        },
        /// A connection's unique name, which no file can know.
        #[error("the {attribute} is a connection's unique name, which no file can know")]
        Unique {
            /// The attribute.
            attribute: &'static str,
        },
        /// A kind of message that is none.
        #[error(
            "the {attribute} is no kind of message: method_call, method_return, signal, error \
             or *"
        )]
        Kind {
            /// The attribute.
            attribute: &'static str,
        },
        /// A word other than `yes` or `no`.
        #[error("the {attribute} is neither \"yes\" nor \"no\"")]
        Answer {
            /// The attribute.
            attribute: &'static str,
        },
        /// An `<include>`, an `<includedir>` or a `<limit>` without what it
        /// names.
        #[error("the element <{0}> names nothing")]
        Unnamed(&'static str),
        /// A form the compiler does not take.
        #[error("{0}")]
        Refused(Refusal),
    }
}

atomos_error::error! {
    /// What of a name's grammar a value breaks, said without the value:
    /// `atomos_dbus::names::Error` quotes the text it refuses, and a
    /// policy file's value is not said (composequiet, coretech-r68 S-A1).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Grammar {
        /// It has no character.
        #[error("an empty {kind} is none")]
        Empty {
            /// What it was read as.
            kind: atomos_dbus::names::Kind,
        },
        /// It is longer than a name of its kind may be.
        #[error("a {kind} of {length} bytes is longer than the 255 a name may have")]
        TooLong {
            /// What it was read as.
            kind: atomos_dbus::names::Kind,
            /// How long it is.
            length: usize,
        },
        /// It breaks the grammar of its kind.
        #[error("it is no {kind}: {why}")]
        Malformed {
            /// What it was read as.
            kind: atomos_dbus::names::Kind,
            /// What of the grammar it breaks.
            why: &'static str,
        },
    }
}

impl From<atomos_dbus::names::Error> for Grammar {
    fn from(refusal: atomos_dbus::names::Error) -> Self {
        match refusal {
            atomos_dbus::names::Error::Empty { kind } => Self::Empty { kind },
            atomos_dbus::names::Error::TooLong { kind, length } => Self::TooLong { kind, length },
            atomos_dbus::names::Error::Malformed { kind, why, .. } => Self::Malformed { kind, why },
        }
    }
}

/// A form of `dbus-daemon`'s the compiler refuses, each with its reason
/// (the module above).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// `at_console`.
    AtConsole,
    /// `context="mandatory"`.
    Mandatory,
    /// `eavesdrop`.
    Eavesdrop,
    /// `send_requested_reply`, `receive_requested_reply`.
    Reply(&'static str),
    /// `user` or `group` on a rule.
    Connect(&'static str),
    /// `send_broadcast`, `min_fds`, `max_fds`.
    Unneeded(&'static str),
    /// An element of the bus's own configuration.
    Configuration(&'static str),
    /// `SELinux`'s `<include>`.
    Selinux(&'static str),
}

impl fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AtConsole => formatter.write_str(
                "at_console is refused: who sits at a seat is no principal the bus can verify; a \
                 seat's rights are its session's and polkit's",
            ),
            Self::Mandatory => formatter.write_str(
                "context=\"mandatory\" is refused: there is no layer above the image's policy",
            ),
            Self::Eavesdrop => formatter.write_str(
                "eavesdrop is refused: watching messages to others is BecomeMonitor's, which the \
                 bus grants by its own rule (P2)",
            ),
            Self::Reply(attribute) => write!(
                formatter,
                "{attribute} is refused: the bus lets through each reply a call waits for and \
                 drops every other itself"
            ),
            Self::Connect(attribute) => write!(
                formatter,
                "a rule's {attribute} is refused: who may connect is the socket's and the \
                 launcher's judgement of each connection (decision 0228)"
            ),
            Self::Unneeded(attribute) => write!(
                formatter,
                "{attribute} is refused: no policy of atomos's images needs it, and the compiler \
                 takes what they need"
            ),
            Self::Configuration(element) => write!(
                formatter,
                "<{element}> is refused: the bus's own configuration is atomos's, never a \
                 package's"
            ),
            Self::Selinux(attribute) => write!(
                formatter,
                "an <include>'s {attribute} is refused: atomos's images run no SELinux"
            ),
        }
    }
}

/// The namespaces a file uses: none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Space {
    /// No namespace: every element and attribute of the format.
    None,
    /// Any other, which the format does not have.
    Other,
}

impl Spaces for Space {
    fn named(namespace: Option<&[u8]>) -> Self {
        namespace.map_or(Self::None, |_| Self::Other)
    }
}

/// The elements of the bus's own configuration, in `dbus-daemon`'s
/// `busconfig.dtd` and its later releases: refused in a policy's file.
const CONFIGURATION: [&str; 16] = [
    "type",
    "user",
    "fork",
    "keep_umask",
    "listen",
    "pidfile",
    "servicedir",
    "servicehelper",
    "auth",
    "standard_session_servicedirs",
    "standard_system_servicedirs",
    "syslog",
    "allow_anonymous",
    "apparmor",
    "selinux",
    "associate",
];

/// The file `input`, read.
///
/// # Errors
///
/// [`Malformed`], at the place of what is refused, and why.
pub fn read(input: &[u8]) -> Result<Document, Malformed> {
    let root: Element<Space> =
        atomos_xml::read_declared(input, &BOUNDS, ROOT).map_err(|error| Malformed {
            at: error.at,
            why: Why::Xml(error.why),
        })?;
    if !root.is(Space::None, ROOT) {
        return Err(Malformed {
            at: root.at,
            why: Why::Root(root.name),
        });
    }
    bare(&root, ROOT)?;
    let mut parts = Vec::new();
    for child in &root.children {
        parts.push(part(child)?);
    }
    Ok(Document { parts })
}

/// What `element`, a child of `<busconfig>`, says.
fn part(element: &Element<Space>) -> Result<Part, Malformed> {
    let refused = |why| Malformed {
        at: element.at,
        why,
    };
    if element.space != Space::None {
        return Err(refused(Why::Element {
            element: element.name.clone(),
            inside: ROOT,
        }));
    }
    match element.name.as_str() {
        "policy" => policy(element),
        "include" => {
            let mut missing_passed = false;
            for attribute in &element.attributes {
                match (attribute.space, attribute.name.as_str()) {
                    (Space::None, "ignore_missing") => {
                        missing_passed =
                            answer("ignore_missing", &attribute.value).map_err(refused)?;
                    }
                    (Space::None, "if_selinux_enabled") => {
                        return Err(refused(Why::Refused(Refusal::Selinux(
                            "if_selinux_enabled",
                        ))));
                    }
                    (Space::None, "selinux_root_relative") => {
                        return Err(refused(Why::Refused(Refusal::Selinux(
                            "selinux_root_relative",
                        ))));
                    }
                    _ => {
                        return Err(refused(Why::Attribute {
                            attribute: attribute.name.clone(),
                            element: "include",
                        }));
                    }
                }
            }
            Ok(Part::Include {
                path: named(element, "include")?,
                missing_passed,
                at: element.at,
            })
        }
        "includedir" => {
            unattributed(element, "includedir")?;
            Ok(Part::Directory {
                path: named(element, "includedir")?,
                at: element.at,
            })
        }
        "limit" => {
            let mut name = None;
            for attribute in &element.attributes {
                if attribute.space == Space::None && attribute.name == "name" {
                    name = Some(attribute.value.clone());
                } else {
                    return Err(refused(Why::Attribute {
                        attribute: attribute.name.clone(),
                        element: "limit",
                    }));
                }
            }
            // A limit holds its value as text: set aside, it is not read.
            childless_children(element, "limit")?;
            Ok(Part::Limit {
                name: name
                    .filter(|name| !name.is_empty())
                    .ok_or_else(|| refused(Why::Unnamed("limit")))?,
                at: element.at,
            })
        }
        other => Err(refused(
            CONFIGURATION
                .iter()
                .find(|element| **element == other)
                .map_or_else(
                    || Why::Element {
                        element: other.to_owned(),
                        inside: ROOT,
                    },
                    |element| Why::Refused(Refusal::Configuration(element)),
                ),
        )),
    }
}

/// A `<policy>`, read.
fn policy(element: &Element<Space>) -> Result<Part, Malformed> {
    let refused = |why| Malformed {
        at: element.at,
        why,
    };
    let mut holder = None;
    for attribute in &element.attributes {
        let read = match (attribute.space, attribute.name.as_str()) {
            (Space::None, "context") => match attribute.value.as_str() {
                "default" => Holder::Default,
                "mandatory" => return Err(refused(Why::Refused(Refusal::Mandatory))),
                other => return Err(refused(Why::Context(other.to_owned()))),
            },
            (Space::None, "user") => Holder::User(account(&attribute.value, "user", element)?),
            (Space::None, "group") => Holder::Group(account(&attribute.value, "group", element)?),
            (Space::None, "at_console") => return Err(refused(Why::Refused(Refusal::AtConsole))),
            _ => {
                return Err(refused(Why::Attribute {
                    attribute: attribute.name.clone(),
                    element: "policy",
                }));
            }
        };
        if holder.replace(read).is_some() {
            return Err(refused(Why::Holder));
        }
    }
    let holder = holder.ok_or_else(|| refused(Why::Holder))?;
    bare(element, "policy")?;
    let mut rules = Vec::new();
    for child in &element.children {
        let verdict = match (child.space, child.name.as_str()) {
            (Space::None, "allow") => Verdict::Allow,
            (Space::None, "deny") => Verdict::Deny,
            _ => {
                return Err(Malformed {
                    at: child.at,
                    why: Why::Element {
                        element: child.name.clone(),
                        inside: "policy",
                    },
                });
            }
        };
        rules.push(Stated {
            verdict,
            permission: rule(child, verdict).map_err(|why| Malformed { at: child.at, why })?,
            at: child.at,
        });
    }
    Ok(Part::Policy {
        holder,
        rules,
        at: element.at,
    })
}

/// A `<policy>`'s user or group, `value`: a name or an id, as written.
fn account(
    value: &str,
    attribute: &'static str,
    element: &Element<Space>,
) -> Result<String, Malformed> {
    if value.trim().is_empty() {
        return Err(Malformed {
            at: element.at,
            why: Why::Nobody(attribute),
        });
    }
    Ok(value.to_owned())
}

/// The kinds of rule, by the attributes that make each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    Own,
    Send,
    Receive,
}

impl Family {
    /// The attribute a rule of the kind is first known by, as a refusal
    /// names it.
    const fn word(self) -> &'static str {
        match self {
            Self::Own => "own",
            Self::Send => "send_*",
            Self::Receive => "receive_*",
        }
    }
}

/// An `<allow>`'s or a `<deny>`'s attributes, read into what it judges.
#[expect(
    clippy::disallowed_methods,
    reason = "a `send_error` or `receive_error` names an error another program answers with, read \
              from a policy file as off a wire, never a name atomos coins (decision 0319)"
)]
fn rule(element: &Element<Space>, verdict: Verdict) -> Result<Permission, Why> {
    let name = verdict.word();
    childless(element, name).map_err(|malformed| malformed.why)?;
    let mut family: Option<Family> = None;
    let mut own: Option<(&'static str, Names)> = None;
    let mut party: Option<(&'static str, Names)> = None;
    let mut criteria = Criteria::any();
    let mut given: Vec<Field> = Vec::new();
    for attribute in &element.attributes {
        let value = attribute.value.as_str();
        let (of, field) = attribute_of(attribute.space, &attribute.name, name)?;
        let attribute_name = field.attribute(of);
        given.push(field);
        match family {
            Some(other) if other != of => {
                return Err(Why::Combined {
                    element: name,
                    first: other.word(),
                    second: attribute_name,
                });
            }
            _ => family = Some(of),
        }
        match field {
            Field::Own(prefix) => {
                let names = names(attribute_name, value, prefix)?;
                if let Some((first, _)) = own.replace((attribute_name, names)) {
                    return Err(Why::Combined {
                        element: name,
                        first,
                        second: attribute_name,
                    });
                }
            }
            Field::Party(prefix) => {
                let names = names(attribute_name, value, prefix)?;
                if let Some((first, _)) = party.replace((attribute_name, names)) {
                    return Err(Why::Combined {
                        element: name,
                        first,
                        second: attribute_name,
                    });
                }
            }
            Field::Interface => {
                criteria.interface = text(attribute_name, value, InterfaceName::read)?;
            }
            Field::Member => criteria.member = text(attribute_name, value, MemberName::read)?,
            Field::Error => criteria.error = text(attribute_name, value, ErrorName::read)?,
            Field::Path => criteria.path = text(attribute_name, value, ObjectPath::read)?,
            Field::Kind => criteria.kind = kind_of(attribute_name, value)?,
        }
    }
    if let Some((_, names)) = party {
        criteria.party = names;
    }
    if let Some(of) = family.filter(|of| *of != Family::Own) {
        // dbus-daemon's own refusals, by the attributes given (a `*`
        // among them; measured on 1.16.6): an error is no interface's
        // member, and a member alone would match a message of no
        // interface.
        if given.contains(&Field::Error)
            && let Some(other) = [Field::Interface, Field::Member]
                .into_iter()
                .find(|other| given.contains(other))
        {
            return Err(Why::Combined {
                element: name,
                first: other.attribute(of),
                second: Field::Error.attribute(of),
            });
        }
        if given.contains(&Field::Member)
            && !given.contains(&Field::Interface)
            && !given.contains(&Field::Path)
        {
            return Err(Why::Memberless {
                element: name,
                attribute: Field::Member.attribute(of),
            });
        }
    }
    match family {
        None => Err(Why::Empty(name)),
        Some(Family::Own) => Ok(Permission::Own(own.map_or(Names::Any, |(_, names)| names))),
        Some(Family::Send) => Ok(Permission::Send(criteria)),
        Some(Family::Receive) => Ok(Permission::Receive(criteria)),
    }
}

/// What the attribute `name` of an `<allow>` or a `<deny>`, `element`, is:
/// of which family of rule, and which of its fields.
fn attribute_of(space: Space, name: &str, element: &'static str) -> Result<(Family, Field), Why> {
    let refused = |refusal| Err(Why::Refused(refusal));
    if space != Space::None {
        return Err(Why::Attribute {
            attribute: name.to_owned(),
            element,
        });
    }
    Ok(match name {
        "own" => (Family::Own, Field::Own(false)),
        "own_prefix" => (Family::Own, Field::Own(true)),
        "send_destination" => (Family::Send, Field::Party(false)),
        "send_destination_prefix" => (Family::Send, Field::Party(true)),
        "receive_sender" => (Family::Receive, Field::Party(false)),
        "send_interface" => (Family::Send, Field::Interface),
        "receive_interface" => (Family::Receive, Field::Interface),
        "send_member" => (Family::Send, Field::Member),
        "receive_member" => (Family::Receive, Field::Member),
        "send_error" => (Family::Send, Field::Error),
        "receive_error" => (Family::Receive, Field::Error),
        "send_path" => (Family::Send, Field::Path),
        "receive_path" => (Family::Receive, Field::Path),
        "send_type" => (Family::Send, Field::Kind),
        "receive_type" => (Family::Receive, Field::Kind),
        "eavesdrop" => return refused(Refusal::Eavesdrop),
        "send_requested_reply" => return refused(Refusal::Reply("send_requested_reply")),
        "receive_requested_reply" => return refused(Refusal::Reply("receive_requested_reply")),
        "user" => return refused(Refusal::Connect("user")),
        "group" => return refused(Refusal::Connect("group")),
        "send_broadcast" => return refused(Refusal::Unneeded("send_broadcast")),
        "min_fds" => return refused(Refusal::Unneeded("min_fds")),
        "max_fds" => return refused(Refusal::Unneeded("max_fds")),
        _ => {
            return Err(Why::Attribute {
                attribute: name.to_owned(),
                element,
            });
        }
    })
}

/// One field of a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Field {
    /// `own`, or `own_prefix` where it is a prefix.
    Own(bool),
    /// `send_destination` or `receive_sender`, or
    /// `send_destination_prefix` where it is a prefix.
    Party(bool),
    Interface,
    Member,
    Error,
    Path,
    Kind,
}

impl Field {
    /// The attribute it is in a rule of `family`.
    const fn attribute(self, family: Family) -> &'static str {
        match (self, family) {
            (Self::Own(false), _) => "own",
            (Self::Own(true), _) => "own_prefix",
            (Self::Party(true), _) => "send_destination_prefix",
            (Self::Party(false), Family::Receive) => "receive_sender",
            (Self::Party(false), _) => "send_destination",
            (Self::Interface, Family::Receive) => "receive_interface",
            (Self::Interface, _) => "send_interface",
            (Self::Member, Family::Receive) => "receive_member",
            (Self::Member, _) => "send_member",
            (Self::Error, Family::Receive) => "receive_error",
            (Self::Error, _) => "send_error",
            (Self::Path, Family::Receive) => "receive_path",
            (Self::Path, _) => "send_path",
            (Self::Kind, Family::Receive) => "receive_type",
            (Self::Kind, _) => "send_type",
        }
    }
}

/// The names `value` of `attribute` stands for: every name for `*` --
/// but a prefix, which is a name -- the one name, or a prefix.
fn names(attribute: &'static str, value: &str, prefix: bool) -> Result<Names, Why> {
    if value == "*" && !prefix {
        return Ok(Names::Any);
    }
    let name = BusName::read(value).map_err(|refusal| Why::Name {
        attribute,
        source: refusal.into(),
    })?;
    if name.is_unique() {
        return Err(Why::Unique { attribute });
    }
    Ok(if prefix {
        Names::Prefix(name)
    } else {
        Names::Exact(name)
    })
}

/// The name `value` of `attribute`, read by `grammar`; `None` for `*`.
fn text<T>(
    attribute: &'static str,
    value: &str,
    grammar: fn(&str) -> Result<T, atomos_dbus::names::Error>,
) -> Result<Option<T>, Why> {
    if value == "*" {
        return Ok(None);
    }
    grammar(value).map(Some).map_err(|refusal| Why::Name {
        attribute,
        source: refusal.into(),
    })
}

/// The kind of message `value` of `attribute` names; `None` for `*`.
fn kind_of(attribute: &'static str, value: &str) -> Result<Option<Kind>, Why> {
    if value == "*" {
        return Ok(None);
    }
    [
        Kind::MethodCall,
        Kind::MethodReturn,
        Kind::Signal,
        Kind::Error,
    ]
    .into_iter()
    .find(|kind| kind.word() == value)
    .map(Some)
    .ok_or(Why::Kind { attribute })
}

/// `yes` or `no`, as `attribute` says it.
fn answer(attribute: &'static str, value: &str) -> Result<bool, Why> {
    match value {
        "yes" => Ok(true),
        "no" => Ok(false),
        _ => Err(Why::Answer { attribute }),
    }
}

/// What `element` names by its text, which is all it holds.
fn named(element: &Element<Space>, name: &'static str) -> Result<String, Malformed> {
    childless_children(element, name)?;
    let text = element.text.trim();
    if text.is_empty() {
        return Err(Malformed {
            at: element.at,
            why: Why::Unnamed(name),
        });
    }
    Ok(text.to_owned())
}

/// Nothing, where `element` holds no text but whitespace.
fn bare(element: &Element<Space>, name: &'static str) -> Result<(), Malformed> {
    if element.text.trim().is_empty() {
        Ok(())
    } else {
        Err(Malformed {
            at: element.at,
            why: Why::Text(name),
        })
    }
}

/// Nothing, where `element` has no child element.
fn childless_children(element: &Element<Space>, name: &'static str) -> Result<(), Malformed> {
    element.children.first().map_or(Ok(()), |child| {
        Err(Malformed {
            at: child.at,
            why: Why::Element {
                element: child.name.clone(),
                inside: name,
            },
        })
    })
}

/// Nothing, where `element` holds neither an element nor text.
fn childless(element: &Element<Space>, name: &'static str) -> Result<(), Malformed> {
    childless_children(element, name)?;
    bare(element, name)
}

/// Nothing, where `element` has no attribute.
fn unattributed(element: &Element<Space>, name: &'static str) -> Result<(), Malformed> {
    element.attributes.first().map_or(Ok(()), |attribute| {
        Err(Malformed {
            at: element.at,
            why: Why::Attribute {
                attribute: attribute.name.clone(),
                element: name,
            },
        })
    })
}
