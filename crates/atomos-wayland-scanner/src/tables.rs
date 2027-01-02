// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! What a protocol's tables say, as data: the oracle the generated tables
//! are held to, apart from the generator.
//!
//! `wayland-backend` reads and checks every message by an interface's
//! table (`wayland_backend::protocol::Interface`): its name and version,
//! and for each request and event in opcode order its name, its signature
//! on the wire, the version it came in, whether it destroys the object, the
//! interface of the object it makes and those of the objects it names. A
//! [`Table`] is that, in terms of this crate's own, so that two readings
//! can be compared:
//!
//! - [`expected`], what the tables of a [`Protocol`] must say, worked out
//!   from the model by the wire format's rules alone -- written apart from
//!   the generator, whose module of tables it does not call;
//! - [`generated`], what a generated `interfaces.rs` says, read back from
//!   its text: its `INTERFACES` list, and each table's struct literal.
//!
//! A test of the protocols' crate reads the third reading, the tables
//! compiled, from `INTERFACES` at run time; a property test generates
//! random protocols and compares the first two; the fuzz target does the
//! same for every protocol it reads. The enumeration an argument takes is
//! in no table -- `wayland-backend` reads it as the integer it is on the
//! wire -- and is held to the model in the same three places, from the
//! generated side files, by [`crate::attribution`].

use std::collections::BTreeMap;

use syn::{Expr, ExprStruct, Item, Lit, Member};

use crate::protocol::{Argument, Kind, Message, Protocol};

/// One interface's table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Table {
    /// The interface's name.
    pub name: String,
    /// Its version.
    pub version: u32,
    /// Its requests, in opcode order.
    pub requests: Vec<Entry>,
    /// Its events, in opcode order.
    pub events: Vec<Entry>,
}

/// A request's or an event's entry in its interface's table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The message's name.
    pub name: String,
    /// Its arguments as the wire carries them, in order.
    pub signature: Vec<Wire>,
    /// The version it came in.
    pub since: u32,
    /// Whether the object is gone once it is sent.
    pub destructor: bool,
    /// The interface of the object it makes, where it makes one of a named
    /// interface.
    pub child: Option<String>,
    /// The interface of each `object` argument, in order; none for an
    /// object of any interface.
    pub objects: Vec<Option<String>>,
}

/// An argument's type on the wire, as `wayland_backend::protocol::
/// ArgumentType` says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wire {
    /// A signed 32-bit integer.
    Int,
    /// An unsigned 32-bit integer.
    Uint,
    /// A 24.8 fixed-point number.
    Fixed,
    /// A string, and whether it may be null.
    Str(Null),
    /// An object's ID, and whether it may be null.
    Object(Null),
    /// The ID of an object the message makes.
    NewId,
    /// An array of bytes.
    Array,
    /// A file descriptor.
    Fd,
}

/// Whether a string or an object may be null: `AllowNull`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Null {
    /// It may.
    Yes,
    /// It may not.
    No,
}

impl Null {
    fn of(nullable: bool) -> Self {
        if nullable { Self::Yes } else { Self::No }
    }
}

/// What the tables of `protocol` must say, one a table for each interface
/// in the XML's order.
///
/// Each argument is one value on the wire, but a `new_id` of no named
/// interface -- the registry's bind -- which the wire carries as three: the
/// interface's name, a string never null; its version; and the new ID.
/// The object a message makes is the interface of its `new_id`, where it
/// names one; the interfaces of its objects are those of its `object`
/// arguments alone.
#[must_use]
pub fn expected(protocol: &Protocol) -> Vec<Table> {
    protocol
        .interfaces
        .iter()
        .map(|interface| Table {
            name: interface.name.clone(),
            version: interface.version,
            requests: interface.requests.iter().map(entry).collect(),
            events: interface.events.iter().map(entry).collect(),
        })
        .collect()
}

fn entry(message: &Message) -> Entry {
    Entry {
        name: message.name.clone(),
        signature: message.arguments.iter().flat_map(wire).collect(),
        since: message.since,
        destructor: message.destructor,
        child: message
            .arguments
            .iter()
            .find_map(|argument| (argument.kind == Kind::NewId).then(|| argument.interface.clone()))
            .flatten(),
        objects: message
            .arguments
            .iter()
            .filter(|argument| argument.kind == Kind::Object)
            .map(|argument| argument.interface.clone())
            .collect(),
    }
}

/// The values `argument` is on the wire.
fn wire(argument: &Argument) -> Vec<Wire> {
    match argument.kind {
        Kind::Int => vec![Wire::Int],
        Kind::Uint => vec![Wire::Uint],
        Kind::Fixed => vec![Wire::Fixed],
        Kind::String => vec![Wire::Str(Null::of(argument.nullable))],
        Kind::Object => vec![Wire::Object(Null::of(argument.nullable))],
        Kind::NewId if argument.interface.is_none() => {
            vec![Wire::Str(Null::No), Wire::Uint, Wire::NewId]
        }
        Kind::NewId => vec![Wire::NewId],
        Kind::Array => vec![Wire::Array],
        Kind::Fd => vec![Wire::Fd],
    }
}

atomos_error::error! {
    /// Why a file's text is not read as generated tables.
    #[derive(Debug)]
    pub enum Unread {
        /// The text is no Rust file.
        #[error("the text is no Rust file")]
        Syntax(#[source] syn::Error),
        /// A part of the file is not as the generator writes a table or the
        /// list of them.
        #[error("{0} is not as the generator writes it")]
        Shape(&'static str),
        /// The list names a constant that is no table of the file.
        #[error("INTERFACES names {0}, which is no table of the file")]
        Listed(String),
        /// A table of the file is not in the list.
        #[error("the table {0} is not in INTERFACES")]
        Unlisted(String),
    }
}

/// What a generated `interfaces.rs` says: its tables, in the order its
/// `INTERFACES` lists them -- every table of the file once.
///
/// A table another protocol's file holds (`crate::wayland::interfaces::
/// WL_SURFACE_INTERFACE`) is named by its constant, which the generator
/// writes as the interface's name in upper case: it is read back in lower
/// case.
///
/// # Errors
///
/// [`Unread`] for text that is no Rust, a table or a list not written as
/// the generator writes them, or a list that is not every table once.
pub fn generated(text: &str) -> Result<Vec<Table>, Unread> {
    let file = syn::parse_file(text).map_err(Unread::Syntax)?;
    let mut tables: BTreeMap<String, ExprStruct> = BTreeMap::new();
    let mut list = None;
    for item in file.items {
        let Item::Static(item) = item else {
            continue;
        };
        let constant = item.ident.to_string();
        match *item.expr {
            Expr::Array(array) if constant == "INTERFACES" => list = Some(array),
            Expr::Struct(table) => {
                tables.insert(constant, table);
            }
            _ => return Err(Unread::Shape("a static")),
        }
    }
    let list = list.ok_or(Unread::Shape("the list INTERFACES"))?;
    let names: BTreeMap<String, String> = tables
        .iter()
        .map(|(constant, table)| Ok((constant.clone(), string(field(table, "name")?)?)))
        .collect::<Result<_, Unread>>()?;
    let mut read = Vec::with_capacity(list.elems.len());
    for element in &list.elems {
        let constant = referenced(element).ok_or(Unread::Shape("an entry of INTERFACES"))?;
        let table = tables.remove(&constant).ok_or(Unread::Listed(constant))?;
        read.push(Table {
            name: string(field(&table, "name")?)?,
            version: number(field(&table, "version")?)?,
            requests: entries(field(&table, "requests")?, &names)?,
            events: entries(field(&table, "events")?, &names)?,
        });
    }
    match tables.into_keys().next() {
        Some(constant) => Err(Unread::Unlisted(constant)),
        None => Ok(read),
    }
}

/// The value of the field `name` of the struct literal `table`.
fn field<'e>(table: &'e ExprStruct, name: &'static str) -> Result<&'e Expr, Unread> {
    table
        .fields
        .iter()
        .find(|field| matches!(&field.member, Member::Named(member) if member == name))
        .map(|field| &field.expr)
        .ok_or(Unread::Shape(name))
}

fn string(expression: &Expr) -> Result<String, Unread> {
    match literal(expression) {
        Some(Lit::Str(text)) => Ok(text.value()),
        _ => Err(Unread::Shape("a name")),
    }
}

fn number(expression: &Expr) -> Result<u32, Unread> {
    match literal(expression) {
        Some(Lit::Int(number)) => number
            .base10_parse()
            .map_err(|_| Unread::Shape("a version")),
        _ => Err(Unread::Shape("a version")),
    }
}

fn truth(expression: &Expr) -> Result<bool, Unread> {
    match literal(expression) {
        Some(Lit::Bool(truth)) => Ok(truth.value),
        _ => Err(Unread::Shape("is_destructor")),
    }
}

fn literal(expression: &Expr) -> Option<&Lit> {
    match expression {
        Expr::Lit(literal) => Some(&literal.lit),
        _ => None,
    }
}

/// The elements of `&[...]`.
fn slice(expression: &Expr) -> Result<impl Iterator<Item = &Expr>, Unread> {
    match expression {
        Expr::Reference(reference) => match &*reference.expr {
            Expr::Array(array) => Ok(array.elems.iter()),
            _ => Err(Unread::Shape("a list")),
        },
        _ => Err(Unread::Shape("a list")),
    }
}

/// The last segment of the path `&PATH` names: a table's constant.
fn referenced(expression: &Expr) -> Option<String> {
    let Expr::Reference(reference) = expression else {
        return None;
    };
    let Expr::Path(path) = &*reference.expr else {
        return None;
    };
    path.path
        .segments
        .last()
        .map(|segment| segment.ident.to_string())
}

/// The interface a table's constant is of: the name it holds where the
/// file has the table, its constant's stem in lower case where another
/// protocol's file has it.
fn interface(constant: &str, names: &BTreeMap<String, String>) -> Result<String, Unread> {
    if let Some(name) = names.get(constant) {
        return Ok(name.clone());
    }
    constant
        .strip_suffix("_INTERFACE")
        .map(str::to_ascii_lowercase)
        .ok_or(Unread::Shape("a table's constant"))
}

/// The entries of a list of `MessageDesc` literals.
fn entries(expression: &Expr, names: &BTreeMap<String, String>) -> Result<Vec<Entry>, Unread> {
    slice(expression)?
        .map(|description| {
            let Expr::Struct(description) = description else {
                return Err(Unread::Shape("a message's description"));
            };
            Ok(Entry {
                name: string(field(description, "name")?)?,
                signature: slice(field(description, "signature")?)?
                    .map(argument)
                    .collect::<Result<_, _>>()?,
                since: number(field(description, "since")?)?,
                destructor: truth(field(description, "is_destructor")?)?,
                child: child(field(description, "child_interface")?, names)?,
                objects: slice(field(description, "arg_interfaces")?)?
                    .map(|object| {
                        let constant =
                            referenced(object).ok_or(Unread::Shape("an object's interface"))?;
                        if constant == "ANONYMOUS_INTERFACE" {
                            Ok(None)
                        } else {
                            interface(&constant, names).map(Some)
                        }
                    })
                    .collect::<Result<_, _>>()?,
            })
        })
        .collect()
}

/// `None`, or `Some(&TABLE)`'s interface.
fn child(expression: &Expr, names: &BTreeMap<String, String>) -> Result<Option<String>, Unread> {
    match expression {
        Expr::Path(path) if path.path.is_ident("None") => Ok(None),
        Expr::Call(call) if matches!(&*call.func, Expr::Path(path) if path.path.is_ident("Some")) =>
        {
            let constant = call
                .args
                .first()
                .and_then(referenced)
                .ok_or(Unread::Shape("child_interface"))?;
            interface(&constant, names).map(Some)
        }
        _ => Err(Unread::Shape("child_interface")),
    }
}

/// `ArgumentType::Int`, or `ArgumentType::Str(AllowNull::Yes)`.
fn argument(expression: &Expr) -> Result<Wire, Unread> {
    let shape = Unread::Shape("an argument's type");
    let (path, null) = match expression {
        Expr::Path(path) => (&path.path, None),
        Expr::Call(call) => match (&*call.func, call.args.first()) {
            (Expr::Path(path), Some(Expr::Path(null))) if call.args.len() == 1 => {
                (&path.path, null.path.segments.last())
            }
            _ => return Err(shape),
        },
        _ => return Err(shape),
    };
    let null = match null.map(|segment| segment.ident.to_string()).as_deref() {
        None => None,
        Some("Yes") => Some(Null::Yes),
        Some("No") => Some(Null::No),
        Some(_) => return Err(shape),
    };
    let kind = path
        .segments
        .last()
        .map(|segment| segment.ident.to_string());
    Ok(match (kind.as_deref(), null) {
        (Some("Int"), None) => Wire::Int,
        (Some("Uint"), None) => Wire::Uint,
        (Some("Fixed"), None) => Wire::Fixed,
        (Some("Str"), Some(null)) => Wire::Str(null),
        (Some("Object"), Some(null)) => Wire::Object(null),
        (Some("NewId"), None) => Wire::NewId,
        (Some("Array"), None) => Wire::Array,
        (Some("Fd"), None) => Wire::Fd,
        _ => return Err(shape),
    })
}

#[cfg(test)]
mod tests {
    use super::{Entry, Null, Table, Wire, generated};

    /// An `interfaces.rs` of one table, `body` its first request's
    /// description, `list` its `INTERFACES`.
    fn file(body: &str, list: &str) -> String {
        format!(
            "pub static INTERFACES: [&Interface; 1] = [{list}];\n\
             pub static A_INTERFACE: Interface = Interface {{\n\
                 name: \"a\", version: 2u32,\n\
                 requests: &[MessageDesc {{ {body} }}],\n\
                 events: &[], c_ptr: None,\n\
             }};\n"
        )
    }

    const WHOLE: &str = "name: \"r\", \
        signature: &[ArgumentType::Int, ArgumentType::Uint, ArgumentType::Fixed, \
            ArgumentType::Str(AllowNull::Yes), ArgumentType::Object(AllowNull::No), \
            ArgumentType::NewId, ArgumentType::Array, ArgumentType::Fd], \
        since: 2u32, is_destructor: true, \
        child_interface: Some(&crate::other::interfaces::B_THING_INTERFACE), \
        arg_interfaces: &[&A_INTERFACE, &ANONYMOUS_INTERFACE]";

    #[test]
    fn a_table_is_read_back_as_written_another_protocol_s_by_its_constant() {
        // Partition: every argument type, a table of the file and one of
        // another protocol's, an anonymous object. Oracle: the text.
        let read = generated(&file(WHOLE, "&A_INTERFACE")).expect("read");
        assert_eq!(
            read,
            [Table {
                name: "a".to_owned(),
                version: 2,
                requests: vec![Entry {
                    name: "r".to_owned(),
                    signature: vec![
                        Wire::Int,
                        Wire::Uint,
                        Wire::Fixed,
                        Wire::Str(Null::Yes),
                        Wire::Object(Null::No),
                        Wire::NewId,
                        Wire::Array,
                        Wire::Fd,
                    ],
                    since: 2,
                    destructor: true,
                    child: Some("b_thing".to_owned()),
                    objects: vec![Some("a".to_owned()), None],
                }],
                events: Vec::new(),
            }]
        );
    }

    #[test]
    fn what_is_no_static_is_passed_over_and_a_message_making_nothing_reads_as_none() {
        // Partition: the imports a generated file opens with, above its
        // tables, and a message whose child is `None`. Oracle: the
        // generator's form of the file (src/interfaces.rs).
        let body = WHOLE.replace("Some(&crate::other::interfaces::B_THING_INTERFACE)", "None");
        let text = format!(
            "use wayland_backend::protocol::{{Interface, MessageDesc}};\n{}",
            file(&body, "&A_INTERFACE")
        );
        let read = generated(&text).expect("read");
        assert_eq!(read[0].name, "a");
        assert_eq!(read[0].requests[0].child, None);
    }

    #[test]
    fn the_registry_s_bind_is_three_values_on_the_wire_and_makes_no_named_object() {
        // Boundary: the one argument the wire carries as three. Oracle: the
        // wire format (wayland.xml's wl_registry.bind, the backend's
        // reading of it).
        let text = "<protocol name=\"p\"><interface name=\"wl_registry\" version=\"1\">\
            <request name=\"bind\"><arg name=\"name\" type=\"uint\"/>\
            <arg name=\"id\" type=\"new_id\"/></request></interface></protocol>";
        let protocol = crate::read(text, "p.xml").expect("read");
        let tables = super::expected(&protocol);
        assert_eq!(
            tables[0].requests[0].signature,
            [Wire::Uint, Wire::Str(Null::No), Wire::Uint, Wire::NewId]
        );
        assert_eq!(tables[0].requests[0].child, None);
    }

    /// The refusal of `text`, said.
    fn refused(text: &str) -> String {
        match generated(text) {
            Ok(read) => panic!("read: {read:?}"),
            Err(refusal) => refusal.to_string(),
        }
    }

    #[test]
    fn a_file_not_as_the_generator_writes_tables_is_refused_naming_the_part() {
        // Partition: one case for each part of a table and of the list.
        // Oracle: the generator's form of a table (src/interfaces.rs).
        for (text, said) in [
            ("pub static", "the text is no Rust file".to_owned()),
            (
                "static X: u8 = 1;",
                "a static is not as the generator writes it".to_owned(),
            ),
            (
                "static A_INTERFACE: Interface = Interface { name: \"a\" };",
                "the list INTERFACES is not as the generator writes it".to_owned(),
            ),
            (
                &file(WHOLE, "A_INTERFACE"),
                "an entry of INTERFACES is not as the generator writes it".to_owned(),
            ),
            (
                &file(WHOLE, "&1"),
                "an entry of INTERFACES is not as the generator writes it".to_owned(),
            ),
            (
                &file(WHOLE, "&B_INTERFACE"),
                "INTERFACES names B_INTERFACE, which is no table of the file".to_owned(),
            ),
            (
                &format!(
                    "{}static C_INTERFACE: Interface = Interface {{ name: \"c\" }};",
                    file(WHOLE, "&A_INTERFACE")
                ),
                "the table C_INTERFACE is not in INTERFACES".to_owned(),
            ),
            (
                &file(WHOLE, "&A_INTERFACE").replace("name: \"a\"", "name: 1"),
                "a name is not as the generator writes it".to_owned(),
            ),
            (
                &file(WHOLE, "&A_INTERFACE").replace("version: 2u32", "version: x"),
                "a version is not as the generator writes it".to_owned(),
            ),
            (
                &file(WHOLE, "&A_INTERFACE").replace("version: 2u32", "version: 9999999999"),
                "a version is not as the generator writes it".to_owned(),
            ),
            (
                &file(WHOLE, "&A_INTERFACE").replace("events: &[]", "events: []"),
                "a list is not as the generator writes it".to_owned(),
            ),
            (
                &file(WHOLE, "&A_INTERFACE").replace("events: &[]", "events: &x"),
                "a list is not as the generator writes it".to_owned(),
            ),
            (
                &file(WHOLE, "&A_INTERFACE").replace("events: &[]", "events: &[1]"),
                "a message's description is not as the generator writes it".to_owned(),
            ),
            (
                &file(WHOLE, "&A_INTERFACE").replace("events: &[], ", ""),
                "events is not as the generator writes it".to_owned(),
            ),
        ] {
            assert_eq!(refused(text), said, "{text}");
        }
    }

    #[test]
    fn a_message_s_description_not_as_the_generator_writes_it_is_refused_naming_the_part() {
        // Partition: one case for each part of a message's description.
        // Oracle: the generator's form of a table (src/interfaces.rs).
        let body = |from: &str, to: &str| file(&WHOLE.replace(from, to), "&A_INTERFACE");
        for (text, said) in [
            (
                &body("is_destructor: true", "is_destructor: 1"),
                "is_destructor is not as the generator writes it".to_owned(),
            ),
            (
                &body("Some(&crate", "Other(&crate"),
                "child_interface is not as the generator writes it".to_owned(),
            ),
            (
                &body(
                    "Some(&crate::other::interfaces::B_THING_INTERFACE)",
                    "Some(1)",
                ),
                "child_interface is not as the generator writes it".to_owned(),
            ),
            (
                &body(
                    "Some(&crate::other::interfaces::B_THING_INTERFACE)",
                    "Some(&B_THING)",
                ),
                "a table's constant is not as the generator writes it".to_owned(),
            ),
            (
                &body("&ANONYMOUS_INTERFACE]", "ANONYMOUS_INTERFACE]"),
                "an object's interface is not as the generator writes it".to_owned(),
            ),
            (
                &body("ArgumentType::Fd]", "1]"),
                "an argument's type is not as the generator writes it".to_owned(),
            ),
            (
                &body("ArgumentType::Fd]", "ArgumentType::Fd(AllowNull::No)]"),
                "an argument's type is not as the generator writes it".to_owned(),
            ),
            (
                &body("ArgumentType::Fd]", "f(1)]"),
                "an argument's type is not as the generator writes it".to_owned(),
            ),
            (
                &body(
                    "ArgumentType::Fd]",
                    "ArgumentType::Str(AllowNull::Perhaps)]",
                ),
                "an argument's type is not as the generator writes it".to_owned(),
            ),
        ] {
            assert_eq!(refused(text), said, "{text}");
        }
    }
}
