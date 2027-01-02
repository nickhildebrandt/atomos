// SPDX-License-Identifier: Apache-2.0

//! A served object's interfaces, described once, as types: each
//! interface's methods with their arguments' signatures, its signals, and
//! its properties with their access ("Introspection Data Format" of the
//! D-Bus Specification 0.43). What GDBus's `GDBusNodeInfo` and
//! `GDBusInterfaceInfo` are to a GLib program, for every program of
//! atomos's: from one description the object's `Introspect` document is
//! written, once, as the object is described ([`Object::document`]), and
//! its standard answers -- `Properties`, and every refusal of what it does
//! not have -- are given ([`crate::served`]).
//!
//! **Written in the program, checked once.** A description is made of
//! constants (`const` items a program writes beside its code), and its
//! interface's name is atomos's or a named standard's, typed
//! ([`ReverseDomainName`], decision 0319). [`Object::new`] holds it to the
//! grammars -- each member a member name, each signature one complete
//! type, no name twice -- before anything of it is served, so that an
//! object never answers by a description that breaks them.
//!
//! **The standard interfaces are the crate's alone.**
//! `org.freedesktop.DBus.Introspectable`, `org.freedesktop.DBus.Peer` and
//! `org.freedesktop.DBus.Properties` are answered by this crate for every
//! object, from the object's description: an object described with one of
//! them is refused ([`Error::Standard`]), so that a hand answer of them
//! cannot be served beside the crate's.

use std::fmt::Write as _;

use atomos_namespace::ReverseDomainName;

use crate::names::MemberName;
use crate::signature::Signature;
use crate::specified::{INTROSPECTABLE, PEER, PROPERTIES};

/// The document type every `Introspect` document begins with, as libdbus,
/// GDBus and sd-bus write it.
pub const DOCUMENT_TYPE: &str = "<!DOCTYPE node PUBLIC \"-//freedesktop//DTD D-BUS Object \
     Introspection 1.0//EN\"\n\"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd\">\n";

/// An argument of a method or a signal: its name, which only the
/// introspection data says, and its type's signature, one complete type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argument {
    name: &'static str,
    signature: &'static str,
}

impl Argument {
    /// The argument `name` of the type `signature`.
    #[must_use]
    pub const fn new(name: &'static str, signature: &'static str) -> Self {
        Self { name, signature }
    }

    /// Its name.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// Its type's signature.
    #[must_use]
    pub const fn signature(&self) -> &'static str {
        self.signature
    }
}

/// A method: its name, what it takes and what it answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Method {
    name: &'static str,
    inputs: &'static [Argument],
    outputs: &'static [Argument],
}

impl Method {
    /// The method `name`, taking `inputs` and answering `outputs`.
    #[must_use]
    pub const fn new(
        name: &'static str,
        inputs: &'static [Argument],
        outputs: &'static [Argument],
    ) -> Self {
        Self {
            name,
            inputs,
            outputs,
        }
    }

    /// Its name.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// What it takes.
    #[must_use]
    pub const fn inputs(&self) -> &'static [Argument] {
        self.inputs
    }

    /// What it answers.
    #[must_use]
    pub const fn outputs(&self) -> &'static [Argument] {
        self.outputs
    }

    /// The signature of what it takes, as a call's header writes it.
    #[must_use]
    pub fn input_signature(&self) -> String {
        self.inputs.iter().map(Argument::signature).collect()
    }
}

/// A signal: its name and what it carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signal {
    name: &'static str,
    arguments: &'static [Argument],
}

impl Signal {
    /// The signal `name`, carrying `arguments`.
    #[must_use]
    pub const fn new(name: &'static str, arguments: &'static [Argument]) -> Self {
        Self { name, arguments }
    }

    /// Its name.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// What it carries.
    #[must_use]
    pub const fn arguments(&self) -> &'static [Argument] {
        self.arguments
    }
}

/// Whether a property is read, written, or both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Read alone.
    Read,
    /// Written alone.
    Write,
    /// Read and written.
    ReadWrite,
}

impl Access {
    /// Its word in the introspection data.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::ReadWrite => "readwrite",
        }
    }

    /// Whether the property may be read.
    #[must_use]
    pub const fn readable(self) -> bool {
        matches!(self, Self::Read | Self::ReadWrite)
    }

    /// Whether the property may be written.
    #[must_use]
    pub const fn writable(self) -> bool {
        matches!(self, Self::Write | Self::ReadWrite)
    }
}

/// A property: its name, its type's signature, one complete type, and its
/// access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Property {
    name: &'static str,
    signature: &'static str,
    access: Access,
}

impl Property {
    /// The property `name` of the type `signature`, as `access` says.
    #[must_use]
    pub const fn new(name: &'static str, signature: &'static str, access: Access) -> Self {
        Self {
            name,
            signature,
            access,
        }
    }

    /// Its name.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// Its type's signature.
    #[must_use]
    pub const fn signature(&self) -> &'static str {
        self.signature
    }

    /// Whether it is read, written, or both.
    #[must_use]
    pub const fn access(&self) -> Access {
        self.access
    }
}

/// An interface: its name, atomos's or a named standard's, and its
/// members.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Interface {
    name: ReverseDomainName,
    methods: &'static [Method],
    signals: &'static [Signal],
    properties: &'static [Property],
}

impl Interface {
    /// The interface `name` of `methods`, `signals` and `properties`.
    #[must_use]
    pub const fn new(
        name: ReverseDomainName,
        methods: &'static [Method],
        signals: &'static [Signal],
        properties: &'static [Property],
    ) -> Self {
        Self {
            name,
            methods,
            signals,
            properties,
        }
    }

    /// Its name.
    #[must_use]
    pub const fn name(&self) -> ReverseDomainName {
        self.name
    }

    /// Its methods.
    #[must_use]
    pub const fn methods(&self) -> &'static [Method] {
        self.methods
    }

    /// Its signals.
    #[must_use]
    pub const fn signals(&self) -> &'static [Signal] {
        self.signals
    }

    /// Its properties.
    #[must_use]
    pub const fn properties(&self) -> &'static [Property] {
        self.properties
    }

    /// Its method `name`, where it has one.
    #[must_use]
    pub fn method(&self, name: &str) -> Option<&'static Method> {
        self.methods.iter().find(|method| method.name == name)
    }

    /// Its signal `name`, where it has one.
    #[must_use]
    pub fn signal(&self, name: &str) -> Option<&'static Signal> {
        self.signals.iter().find(|signal| signal.name == name)
    }

    /// Its property `name`, where it has one.
    #[must_use]
    pub fn property(&self, name: &str) -> Option<&'static Property> {
        self.properties
            .iter()
            .find(|property| property.name == name)
    }
}

/// `org.freedesktop.DBus.Introspectable`, as the crate answers it.
pub(crate) const INTROSPECTION: Interface = Interface::new(
    INTROSPECTABLE,
    &[Method::new(
        "Introspect",
        &[],
        &[Argument::new("xml_data", "s")],
    )],
    &[],
    &[],
);

/// `org.freedesktop.DBus.Peer`, as the crate answers it on every
/// connection.
pub(crate) const PEERING: Interface = Interface::new(
    PEER,
    // `GetMachineId` refused where a connection keeps the machine's
    // identity (`served::Identity`, decision 0150).
    &[
        Method::new("Ping", &[], &[]),
        Method::new("GetMachineId", &[], &[Argument::new("machine_uuid", "s")]),
    ],
    &[],
    &[],
);

/// `org.freedesktop.DBus.Properties.Get`.
pub(crate) const GET: Method = Method::new(
    "Get",
    &[
        Argument::new("interface_name", "s"),
        Argument::new("property_name", "s"),
    ],
    &[Argument::new("value", "v")],
);

/// `org.freedesktop.DBus.Properties.GetAll`.
pub(crate) const GET_ALL: Method = Method::new(
    "GetAll",
    &[Argument::new("interface_name", "s")],
    &[Argument::new("props", "a{sv}")],
);

/// `org.freedesktop.DBus.Properties.Set`.
pub(crate) const SET: Method = Method::new(
    "Set",
    &[
        Argument::new("interface_name", "s"),
        Argument::new("property_name", "s"),
        Argument::new("value", "v"),
    ],
    &[],
);

/// `org.freedesktop.DBus.Properties`, as the crate answers it.
pub(crate) const PROPERTIES_INTERFACE: Interface = Interface::new(
    PROPERTIES,
    &[GET, GET_ALL, SET],
    &[Signal::new(
        "PropertiesChanged",
        &[
            Argument::new("interface_name", "s"),
            Argument::new("changed_properties", "a{sv}"),
            Argument::new("invalidated_properties", "as"),
        ],
    )],
    &[],
);

/// The standard interfaces every object has, as its document lists them.
const STANDARD: [&Interface; 3] = [&PEERING, &INTROSPECTION, &PROPERTIES_INTERFACE];

atomos_error::error! {
    /// Why a description describes no object that may be served.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// One of the interfaces the crate answers for every object.
        #[error("{0} is answered by atomos-dbus for every object, never by a description's own")]
        Standard(ReverseDomainName),
        /// An interface described twice.
        #[error("the interface {0} is described twice")]
        Twice(ReverseDomainName),
        /// A member that is no member name, or named twice in its interface.
        #[error("the interface {interface} names the member {member:?} wrongly or twice")]
        Member {
            /// The interface.
            interface: ReverseDomainName,
            /// The member, as described.
            member: &'static str,
        },
        /// A signature that is no single complete type.
        #[error(
            "the member {member} of {interface} has a type {signature:?} that is no single complete type"
        )]
        Signature {
            /// The interface.
            interface: ReverseDomainName,
            /// The member the argument or the property is of.
            member: &'static str,
            /// The signature, as described.
            signature: &'static str,
        },
        /// An argument whose name is no name the introspection data may
        /// write.
        #[error("the member {member} of {interface} has an argument named {argument:?}")]
        Argument {
            /// The interface.
            interface: ReverseDomainName,
            /// The member.
            member: &'static str,
            /// The argument's name, as described.
            argument: &'static str,
        },
    }
}

/// An object's interfaces, held to the grammars, and its `Introspect`
/// document, written once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object {
    interfaces: Vec<&'static Interface>,
    document: String,
}

impl Object {
    /// The object of `interfaces`, in the order given.
    ///
    /// # Errors
    ///
    /// [`Error`] for the first rule the description breaks: a standard
    /// interface described, an interface twice, a member named wrongly or
    /// twice, a type that is no single complete type, an argument's name
    /// that is no name.
    pub fn new(interfaces: &[&'static Interface]) -> Result<Self, Error> {
        for (index, interface) in interfaces.iter().enumerate() {
            let name = interface.name;
            if STANDARD.iter().any(|standard| standard.name == name) {
                return Err(Error::Standard(name));
            }
            if interfaces[..index].iter().any(|before| before.name == name) {
                return Err(Error::Twice(name));
            }
            checked(interface)?;
        }
        let interfaces = interfaces.to_vec();
        let document = written(STANDARD.iter().copied().chain(interfaces.iter().copied()));
        Ok(Self {
            interfaces,
            document,
        })
    }

    /// Its interfaces, as described.
    #[must_use]
    pub fn interfaces(&self) -> &[&'static Interface] {
        &self.interfaces
    }

    /// Its interface `name`, where it has one.
    #[must_use]
    pub fn interface(&self, name: &str) -> Option<&'static Interface> {
        self.interfaces
            .iter()
            .copied()
            .find(|interface| interface.name.word() == name)
    }

    /// Its `Introspect` document without the objects below it: the
    /// standard interfaces, then its own, closed by `</node>`.
    #[must_use]
    pub fn document(&self) -> &str {
        &self.document
    }

    /// Its `Introspect` document with the objects below it, `children`,
    /// each one path element, listed before the document's close.
    #[must_use]
    pub fn document_with(&self, children: &[&str]) -> String {
        with_children(&self.document, children)
    }
}

/// The document of a path no object is at, which `children` are below:
/// their names alone, as GDBus and sd-bus answer it.
#[must_use]
pub fn document_of_children(children: &[&str]) -> String {
    with_children(&format!("{DOCUMENT_TYPE}<node>\n</node>\n"), children)
}

/// `document`, closed by `</node>\n`, with `children` listed before its
/// close.
fn with_children(document: &str, children: &[&str]) -> String {
    let open = document.strip_suffix("</node>\n").unwrap_or(document);
    let mut text = open.to_owned();
    for child in children {
        // A path element is of `[A-Za-z0-9_]` alone: nothing to escape.
        let _ = writeln!(text, " <node name=\"{child}\"/>");
    }
    text.push_str("</node>\n");
    text
}

/// `interface` held to the grammars.
fn checked(interface: &Interface) -> Result<(), Error> {
    let name = interface.name;
    let member = |member: &'static str| Error::Member {
        interface: name,
        member,
    };
    let members = interface
        .methods
        .iter()
        .map(|method| (method.name, [method.inputs, method.outputs].concat()))
        .chain(
            interface
                .signals
                .iter()
                .map(|signal| (signal.name, signal.arguments.to_vec())),
        );
    let mut named: Vec<&str> = Vec::new();
    for (member_name, arguments) in members {
        if MemberName::read(member_name).is_err() || named.contains(&member_name) {
            return Err(member(member_name));
        }
        named.push(member_name);
        for argument in arguments {
            typed(name, member_name, argument.signature)?;
            if !is_argument_name(argument.name) {
                return Err(Error::Argument {
                    interface: name,
                    member: member_name,
                    argument: argument.name,
                });
            }
        }
    }
    let mut properties: Vec<&str> = Vec::new();
    for property in interface.properties {
        if MemberName::read(property.name).is_err() || properties.contains(&property.name) {
            return Err(member(property.name));
        }
        properties.push(property.name);
        typed(name, property.name, property.signature)?;
    }
    Ok(())
}

/// That `signature` of `member` of `interface` is one complete type.
fn typed(
    interface: ReverseDomainName,
    member: &'static str,
    signature: &'static str,
) -> Result<(), Error> {
    Signature::single(signature)
        .map(drop)
        .map_err(|_| Error::Signature {
            interface,
            member,
            signature,
        })
}

/// Whether `name` is a name an argument may have in the introspection
/// data: a C identifier, as GDBus's generator and sd-bus require it, which
/// no character of XML's markup is.
fn is_argument_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// The `Introspect` document of `interfaces`, closed by `</node>`. Every
/// name and signature in it is held to its grammar, no character of which
/// XML marks up, so nothing is escaped.
fn written<'a>(interfaces: impl Iterator<Item = &'a Interface>) -> String {
    let mut text = format!("{DOCUMENT_TYPE}<node>\n");
    for interface in interfaces {
        let _ = writeln!(text, " <interface name=\"{}\">", interface.name.word());
        for method in interface.methods {
            let arguments = method
                .inputs
                .iter()
                .map(|argument| (argument, "in"))
                .chain(method.outputs.iter().map(|argument| (argument, "out")));
            element(&mut text, "method", method.name, arguments);
        }
        for signal in interface.signals {
            let arguments = signal.arguments.iter().map(|argument| (argument, ""));
            element(&mut text, "signal", signal.name, arguments);
        }
        for property in interface.properties {
            let _ = writeln!(
                text,
                "  <property name=\"{}\" type=\"{}\" access=\"{}\"/>",
                property.name,
                property.signature,
                property.access.word()
            );
        }
        text.push_str(" </interface>\n");
    }
    text.push_str("</node>\n");
    text
}

/// The element `kind` of `name` written into `text`, with `arguments`,
/// each with its direction where it has one.
fn element<'a>(
    text: &mut String,
    kind: &str,
    name: &str,
    arguments: impl Iterator<Item = (&'a Argument, &'static str)>,
) {
    let mut arguments = arguments.peekable();
    if arguments.peek().is_none() {
        let _ = writeln!(text, "  <{kind} name=\"{name}\"/>");
        return;
    }
    let _ = writeln!(text, "  <{kind} name=\"{name}\">");
    for (argument, direction) in arguments {
        let _ = write!(
            text,
            "   <arg name=\"{}\" type=\"{}\"",
            argument.name, argument.signature
        );
        if !direction.is_empty() {
            let _ = write!(text, " direction=\"{direction}\"");
        }
        text.push_str("/>\n");
    }
    let _ = writeln!(text, "  </{kind}>");
}

#[cfg(test)]
mod tests {
    use atomos_namespace::ReverseDomainName;
    use proptest::prelude::{Just, Strategy, prop_assert, prop_oneof, proptest};

    use super::{
        Access, Argument, DOCUMENT_TYPE, Error, INTROSPECTION, Interface, Method, Object, PEERING,
        PROPERTIES_INTERFACE, Property, Signal, document_of_children,
    };
    use crate::specified::{INTROSPECTABLE, PEER, PROPERTIES};

    /// An interface of no service's, for the tests.
    const TEST: ReverseDomainName = atomos_namespace::name!("Test", "Described");

    /// An interface of every kind of member.
    const DESCRIBED: Interface = Interface::new(
        TEST,
        &[
            Method::new(
                "Ask",
                &[Argument::new("question", "s"), Argument::new("times", "u")],
                &[Argument::new("answers", "as")],
            ),
            Method::new("Quit", &[], &[]),
        ],
        &[Signal::new("Told", &[Argument::new("what", "a{sv}")])],
        &[
            Property::new("Count", "u", Access::Read),
            Property::new("Name", "s", Access::ReadWrite),
            Property::new("Secret", "s", Access::Write),
        ],
    );

    /// Verifies: REQ-BUS-163. Technique: example. Oracle: specification
    /// -- the D-Bus Specification 0.43, "Introspection Data Format", and
    /// the document GDBus writes for the same interface.
    #[test]
    fn the_document_lists_the_standard_interfaces_and_then_the_object_s_own() {
        let object = Object::new(&[&DESCRIBED]).expect("described");
        let document = object.document();
        assert!(document.starts_with(DOCUMENT_TYPE));
        let own = &document[document
            .find("<interface name=\"de.ts13.atomos.Test.Described\">")
            .expect("its own")..];
        assert_eq!(
            own,
            "<interface name=\"de.ts13.atomos.Test.Described\">
  <method name=\"Ask\">
   <arg name=\"question\" type=\"s\" direction=\"in\"/>
   <arg name=\"times\" type=\"u\" direction=\"in\"/>
   <arg name=\"answers\" type=\"as\" direction=\"out\"/>
  </method>
  <method name=\"Quit\"/>
  <signal name=\"Told\">
   <arg name=\"what\" type=\"a{sv}\"/>
  </signal>
  <property name=\"Count\" type=\"u\" access=\"read\"/>
  <property name=\"Name\" type=\"s\" access=\"readwrite\"/>
  <property name=\"Secret\" type=\"s\" access=\"write\"/>
 </interface>
</node>
"
        );
        for standard in [PEER, INTROSPECTABLE, PROPERTIES] {
            assert!(
                document.contains(&format!("<interface name=\"{}\">", standard.word())),
                "{standard}"
            );
        }
        assert_eq!(object.interfaces(), [&DESCRIBED]);
        assert_eq!(object.interface(TEST.word()), Some(&DESCRIBED));
        assert_eq!(object.interface(PEER.word()), None);
        assert_eq!(
            DESCRIBED.method("Ask").map(Method::input_signature),
            Some("su".to_owned())
        );
        assert_eq!(
            DESCRIBED
                .signal("Told")
                .map(Signal::arguments)
                .map(<[_]>::len),
            Some(1)
        );
        assert_eq!(
            DESCRIBED.property("Name").map(Property::access),
            Some(Access::ReadWrite)
        );
        assert_eq!(DESCRIBED.method("Told"), None);
    }

    /// Verifies: REQ-BUS-163. Technique: example. Oracle: specification
    /// -- GDBus and sd-bus list the objects below a path as `<node
    /// name=.../>` elements.
    #[test]
    fn the_objects_below_are_listed_before_the_document_closes() {
        let object = Object::new(&[]).expect("described");
        let listed = object.document_with(&["a", "b_1"]);
        assert!(
            listed
                .ends_with(" </interface>\n <node name=\"a\"/>\n <node name=\"b_1\"/>\n</node>\n")
        );
        assert_eq!(
            document_of_children(&["c"]),
            format!("{DOCUMENT_TYPE}<node>\n <node name=\"c\"/>\n</node>\n")
        );
    }

    /// Verifies: REQ-BUS-164. Technique: partition, each standard
    /// interface. Oracle: specification -- the standard interfaces are the
    /// crate's to answer (the module's rule).
    #[test]
    fn an_object_described_with_a_standard_interface_is_refused() {
        const OWN_PEER: Interface =
            Interface::new(PEER, &[Method::new("Ping", &[], &[])], &[], &[]);
        for standard in [&INTROSPECTION, &PEERING, &PROPERTIES_INTERFACE] {
            assert_eq!(
                Object::new(&[&DESCRIBED, standard]),
                Err(Error::Standard(standard.name()))
            );
        }
        // The same name, described by a program, is refused alike.
        assert_eq!(
            Object::new(&[&OWN_PEER])
                .map(drop)
                .map_err(|error| error.to_string()),
            Err(
                "org.freedesktop.DBus.Peer is answered by atomos-dbus for every object, never by \
                 a description's own"
                    .to_owned()
            )
        );
    }

    /// Verifies: REQ-BUS-163. Technique: partition, each rule a
    /// description may break. Oracle: specification -- the grammars of
    /// member names and signatures.
    #[test]
    fn a_description_that_breaks_a_grammar_is_refused_saying_where() {
        const TWICE: Interface = Interface::new(
            TEST,
            &[Method::new("A", &[], &[]), Method::new("A", &[], &[])],
            &[],
            &[],
        );
        const NAMELESS: Interface = Interface::new(TEST, &[Method::new("1a", &[], &[])], &[], &[]);
        const UNTYPED: Interface = Interface::new(
            TEST,
            &[],
            &[Signal::new("S", &[Argument::new("a", "ss")])],
            &[],
        );
        const BADLY_NAMED: Interface = Interface::new(
            TEST,
            &[Method::new("M", &[Argument::new("a\"", "s")], &[])],
            &[],
            &[],
        );
        const PROPERTY_TWICE: Interface = Interface::new(
            TEST,
            &[],
            &[],
            &[
                Property::new("P", "u", Access::Read),
                Property::new("P", "u", Access::Read),
            ],
        );
        const PROPERTY_UNTYPED: Interface =
            Interface::new(TEST, &[], &[], &[Property::new("P", "", Access::Read)]);
        for (interfaces, refused, said) in [
            (
                vec![&DESCRIBED, &DESCRIBED],
                Error::Twice(TEST),
                "the interface de.ts13.atomos.Test.Described is described twice",
            ),
            (
                vec![&TWICE],
                Error::Member {
                    interface: TEST,
                    member: "A",
                },
                "the interface de.ts13.atomos.Test.Described names the member \"A\" wrongly or twice",
            ),
            (
                vec![&NAMELESS],
                Error::Member {
                    interface: TEST,
                    member: "1a",
                },
                "the interface de.ts13.atomos.Test.Described names the member \"1a\" wrongly or twice",
            ),
            (
                vec![&UNTYPED],
                Error::Signature {
                    interface: TEST,
                    member: "S",
                    signature: "ss",
                },
                "the member S of de.ts13.atomos.Test.Described has a type \"ss\" that is no single \
                 complete type",
            ),
            (
                vec![&BADLY_NAMED],
                Error::Argument {
                    interface: TEST,
                    member: "M",
                    argument: "a\"",
                },
                "the member M of de.ts13.atomos.Test.Described has an argument named \"a\\\"\"",
            ),
            (
                vec![&PROPERTY_TWICE],
                Error::Member {
                    interface: TEST,
                    member: "P",
                },
                "the interface de.ts13.atomos.Test.Described names the member \"P\" wrongly or twice",
            ),
            (
                vec![&PROPERTY_UNTYPED],
                Error::Signature {
                    interface: TEST,
                    member: "P",
                    signature: "",
                },
                "the member P of de.ts13.atomos.Test.Described has a type \"\" that is no single \
                 complete type",
            ),
        ] {
            let made = Object::new(&interfaces);
            assert_eq!(made, Err(refused));
            assert_eq!(
                made.map(drop).map_err(|error| error.to_string()),
                Err(said.to_owned())
            );
        }
        assert!(!super::is_argument_name(""));
        assert!(super::is_argument_name("_a1"));
    }

    /// One complete type, as a strategy.
    fn single() -> impl Strategy<Value = &'static str> {
        prop_oneof![
            Just("s"),
            Just("u"),
            Just("a{sv}"),
            Just("(ii)"),
            Just("v"),
            Just("ao")
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-BUS-163. Technique: property over descriptions.
        /// Oracle: specification -- each property and method described
        /// is listed once, with its type.
        #[test]
        fn every_member_described_is_in_the_document_with_its_type(signature in single()) {
            let arguments: &'static [Argument] =
                Box::leak(vec![Argument::new("a", signature)].into_boxed_slice());
            let properties: &'static [Property] =
                Box::leak(vec![Property::new("P", signature, Access::Read)].into_boxed_slice());
            let methods: &'static [Method] =
                Box::leak(vec![Method::new("M", arguments, &[])].into_boxed_slice());
            let interface: &'static Interface =
                Box::leak(Box::new(Interface::new(TEST, methods, &[], properties)));
            let object = Object::new(&[interface]).expect("described");
            let property = format!("<property name=\"P\" type=\"{signature}\" access=\"read\"/>");
            let argument = format!("<arg name=\"a\" type=\"{signature}\" direction=\"in\"/>");
            prop_assert!(object.document().contains(&property));
            prop_assert!(object.document().contains(&argument));
        }
    }
}
