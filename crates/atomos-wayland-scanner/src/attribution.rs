// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Which enumeration each argument's Rust type is of: the part of a
//! protocol no table holds -- `wayland-backend` reads an enumeration as the
//! integer it is on the wire -- held to the model apart from the generator.
//!
//! An argument the XML gives an enumeration (`enum="format"`, the
//! interface's own; `enum="wl_shm.format"`, another's) is written in a
//! generated side file twice over: as a field of its message's variant of
//! `Request` or `Event` -- on a server's side, of `Making` for a request
//! that makes an object --, typed `WEnum<Format>` or
//! `WEnum<wl_shm::Format>`;
//! and, where the side sends the message, as a parameter of the method that
//! sends it, typed `Format` or `wl_shm::Format`. A [`Typed`] is one such
//! place, so that two readings can be compared:
//!
//! - [`expected`], the places a side file of an interface must type by an
//!   enumeration, worked out from the model alone -- which interface a
//!   reference names is resolved here, apart from the generator's scope;
//!   the names' spelling in Rust is the crate's one rule of it
//!   (`naming`);
//! - [`generated`], the places a generated side file types by an
//!   enumeration, read back from its text.
//!
//! Both are sorted, so that a field typed by the wrong enumeration, or by
//! none, shows as a place missing from the one and another in its stead.
//! The protocols' crate compares the two for every side file it holds, a
//! property test for random protocols, and the fuzz target for every
//! protocol it reads -- as they compare the tables (`crate::tables`).

use std::collections::BTreeSet;

use syn::{
    Fields, FnArg, GenericArgument, ImplItem, Item, ItemEnum, Pat, Path, PathArguments, Signature,
    Type,
};

use crate::Side;
use crate::naming::{camel, snake};
use crate::protocol::{Interface, Message};

/// Where an argument's type is written.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Site {
    /// A field of `Request`'s variant of this name, or, on a server's side,
    /// of `Making`'s for a request that makes an object.
    Request(String),
    /// A field of `Event`'s variant of this name.
    Event(String),
    /// A parameter of the sending method of this name.
    Method(String),
}

/// An argument typed by an enumeration, where its type is written.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Typed {
    /// The variant's field or the method's parameter.
    pub site: Site,
    /// The field's or the parameter's name.
    pub argument: String,
    /// The interface whose enumeration it is.
    pub interface: String,
    /// The enumeration's type: its name in camel case.
    pub enumeration: String,
}

/// The places `side`'s file of `interface` must type by an enumeration,
/// sorted: each argument naming one, as a field of its message's variant
/// and, for a message the side sends -- a server's events, a client's
/// requests -- as a parameter of the method sending it.
#[must_use]
pub fn expected(interface: &Interface, side: Side) -> Vec<Typed> {
    let (requests, events) = match side {
        Side::Server => (false, true),
        Side::Client => (true, false),
    };
    let mut typed = Vec::new();
    for (messages, variant, sent) in [
        (
            &interface.requests,
            Site::Request as fn(String) -> Site,
            requests,
        ),
        (&interface.events, Site::Event, events),
    ] {
        for message in messages {
            places(
                interface,
                message,
                &variant(camel(&message.name)),
                &mut typed,
            );
            if sent {
                places(
                    interface,
                    message,
                    &Site::Method(snake(&message.name)),
                    &mut typed,
                );
            }
        }
    }
    typed.sort();
    typed
}

/// Each argument of `message` naming an enumeration, at `site`.
fn places(interface: &Interface, message: &Message, site: &Site, typed: &mut Vec<Typed>) {
    for argument in &message.arguments {
        let Some(reference) = &argument.enumeration else {
            continue;
        };
        let (owner, name) = reference
            .split_once('.')
            .unwrap_or((&interface.name, reference));
        typed.push(Typed {
            site: site.clone(),
            argument: snake(&argument.name),
            interface: owner.to_owned(),
            enumeration: camel(name),
        });
    }
}

atomos_error::error! {
    /// Why a file's text is not read as a generated side file.
    #[derive(Debug)]
    pub enum Unread {
        /// The text is no Rust file.
        #[error("the text is no Rust file")]
        Syntax(#[source] syn::Error),
        /// A part of the file is not as the generator writes it.
        #[error("{0} is not as the generator writes it")]
        Shape(&'static str),
    }
}

/// The places the generated side file of `interface` types by an
/// enumeration, sorted.
///
/// A field is typed by one where its type is `WEnum<P>`; a sending method's
/// parameter -- in the file's inherent `impl` of the interface's type --
/// where its type is a path of two names, `wl_shm::Format`, or of one that
/// names a type the file declares -- an enumeration's `enum`, a bit
/// field's `struct` -- `Format`, and not one of the method's own type
/// parameters. A path of one name is an enumeration of `interface`; of
/// two, the first is the interface.
///
/// # Errors
///
/// [`Unread`] for text that is no Rust; a file without the enumeration
/// `Request`, `Event` or the inherent `impl`; a variant with unnamed
/// fields; a `WEnum` not of one such path; a parameter not bound to a name;
/// or a parameter's type a plain path of more than two names.
pub fn generated(text: &str, interface: &str) -> Result<Vec<Typed>, Unread> {
    let file = syn::parse_file(text).map_err(Unread::Syntax)?;
    generated_in(&file, interface)
}

/// The places the generated side file of `interface`, parsed already,
/// types by an enumeration, sorted: [`generated`] for a reader that holds
/// the file's syntax tree, so that it is not parsed twice.
///
/// # Errors
///
/// [`Unread`] as [`generated`] says, but for text that is no Rust.
pub fn generated_in(file: &syn::File, interface: &str) -> Result<Vec<Typed>, Unread> {
    let declared: BTreeSet<String> = file
        .items
        .iter()
        .filter_map(|item| match item {
            Item::Enum(enumeration) => Some(enumeration.ident.to_string()),
            Item::Struct(bits) => Some(bits.ident.to_string()),
            _ => None,
        })
        .collect();
    let mut typed = Vec::new();
    for (name, site, missing) in [
        (
            "Request",
            Site::Request as fn(String) -> Site,
            "the enumeration Request",
        ),
        ("Event", Site::Event, "the enumeration Event"),
    ] {
        let enumeration = file
            .items
            .iter()
            .find_map(|item| match item {
                Item::Enum(enumeration) if enumeration.ident == name => Some(enumeration),
                _ => None,
            })
            .ok_or(Unread::Shape(missing))?;
        fields(enumeration, site, interface, &mut typed)?;
    }
    // A server's requests that make an object, apart from the rest: there
    // where the side has them, read as requests.
    if let Some(making) = file.items.iter().find_map(|item| match item {
        Item::Enum(enumeration) if enumeration.ident == "Making" => Some(enumeration),
        _ => None,
    }) {
        fields(making, Site::Request, interface, &mut typed)?;
    }
    let own = camel(interface);
    let mut methods = false;
    for item in &file.items {
        match item {
            Item::Impl(block)
                if block.trait_.is_none()
                    && matches!(&*block.self_ty, Type::Path(path) if path.path.is_ident(&own)) =>
            {
                methods = true;
                for method in &block.items {
                    if let ImplItem::Fn(method) = method {
                        parameters(&method.sig, interface, &declared, &mut typed)?;
                    }
                }
            }
            _ => {}
        }
    }
    if !methods {
        return Err(Unread::Shape("the impl of the interface's type"));
    }
    typed.sort();
    Ok(typed)
}

/// The parameters of the sending method `signature` typed by an
/// enumeration: a type `declared` in the file, or another interface's.
fn parameters(
    signature: &Signature,
    interface: &str,
    declared: &BTreeSet<String>,
    typed: &mut Vec<Typed>,
) -> Result<(), Unread> {
    let generic: BTreeSet<String> = signature
        .generics
        .type_params()
        .map(|parameter| parameter.ident.to_string())
        .collect();
    for input in &signature.inputs {
        let FnArg::Typed(parameter) = input else {
            continue;
        };
        let Pat::Ident(name) = &*parameter.pat else {
            return Err(Unread::Shape("a parameter"));
        };
        let Some(path) = plain(&parameter.ty) else {
            continue;
        };
        let (owner, enumeration) = match path.segments.len() {
            1 => {
                let enumeration = path.segments[0].ident.to_string();
                if !declared.contains(&enumeration) || generic.contains(&enumeration) {
                    continue;
                }
                (interface.to_owned(), enumeration)
            }
            2 => (
                path.segments[0].ident.to_string(),
                path.segments[1].ident.to_string(),
            ),
            _ => return Err(Unread::Shape("a parameter's type")),
        };
        typed.push(Typed {
            site: Site::Method(signature.ident.to_string()),
            argument: name.ident.to_string(),
            interface: owner,
            enumeration,
        });
    }
    Ok(())
}

/// The fields of `enumeration`'s variants typed `WEnum<P>`, at `site`.
fn fields(
    enumeration: &ItemEnum,
    site: fn(String) -> Site,
    interface: &str,
    typed: &mut Vec<Typed>,
) -> Result<(), Unread> {
    for variant in &enumeration.variants {
        let fields = match &variant.fields {
            Fields::Named(fields) => &fields.named,
            Fields::Unit => continue,
            Fields::Unnamed(_) => return Err(Unread::Shape("a message's variant")),
        };
        for field in fields {
            let Some(path) = plain_but_last(&field.ty, "WEnum") else {
                continue;
            };
            let shape = Unread::Shape("a field's enumeration");
            let PathArguments::AngleBracketed(arguments) = path else {
                return Err(shape);
            };
            let (Some(GenericArgument::Type(argument)), 1) =
                (arguments.args.first(), arguments.args.len())
            else {
                return Err(shape);
            };
            let (owner, name) = match plain(argument).map(|path| &path.segments) {
                Some(segments) if segments.len() == 1 => {
                    (interface.to_owned(), segments[0].ident.to_string())
                }
                Some(segments) if segments.len() == 2 => {
                    (segments[0].ident.to_string(), segments[1].ident.to_string())
                }
                _ => return Err(shape),
            };
            typed.push(Typed {
                site: site(variant.ident.to_string()),
                argument: field
                    .ident
                    .as_ref()
                    .map_or_else(String::new, ToString::to_string),
                interface: owner,
                enumeration: name,
            });
        }
    }
    Ok(())
}

/// The path `ty` is, where it is one of names alone: no `<T as X>::`, no
/// leading `::`, no generic arguments.
fn plain(ty: &Type) -> Option<&Path> {
    match ty {
        Type::Path(path)
            if path.qself.is_none()
                && path.path.leading_colon.is_none()
                && path
                    .path
                    .segments
                    .iter()
                    .all(|segment| segment.arguments.is_none()) =>
        {
            Some(&path.path)
        }
        _ => None,
    }
}

/// The arguments of `ty`, where it is the one name `last` with them.
fn plain_but_last<'t>(ty: &'t Type, last: &str) -> Option<&'t PathArguments> {
    match ty {
        Type::Path(path)
            if path.qself.is_none()
                && path.path.leading_colon.is_none()
                && path.path.segments.len() == 1
                && path.path.segments[0].ident == last =>
        {
            Some(&path.path.segments[0].arguments)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;

    use super::{Site, Typed, expected, generated};
    use crate::{Side, Source, Tree};

    /// Interface `a` takes its own enumeration and `b`'s, in a request and
    /// an event; `b` declares its own.
    const PROTOCOL: &str = "<protocol name=\"p\">\
        <interface name=\"a\" version=\"1\">\
        <request name=\"set\"><arg name=\"mode\" type=\"uint\" enum=\"mode\"/>\
        <arg name=\"kind\" type=\"int\" enum=\"b.kind\"/></request>\
        <event name=\"told\"><arg name=\"mode\" type=\"uint\" enum=\"a.mode\"/></event>\
        <enum name=\"mode\"><entry name=\"on\" value=\"0\"/></enum></interface>\
        <interface name=\"b\" version=\"1\">\
        <enum name=\"kind\"><entry name=\"one\" value=\"1\"/></enum></interface>\
        </protocol>";

    fn tree() -> (crate::protocol::Protocol, Tree) {
        let protocol = crate::read(PROTOCOL, "p.xml").expect("read");
        let source = Source {
            module: "p".to_owned(),
            file: "protocols/p.xml".to_owned(),
            protocol: protocol.clone(),
            sides: vec![Side::Server, Side::Client],
            interfaces: BTreeMap::new(),
        };
        (protocol, crate::generate(&[source]).expect("generated"))
    }

    fn typed(site: Site, argument: &str, interface: &str, enumeration: &str) -> Typed {
        Typed {
            site,
            argument: argument.to_owned(),
            interface: interface.to_owned(),
            enumeration: enumeration.to_owned(),
        }
    }

    #[test]
    fn each_argument_naming_an_enumeration_is_typed_by_it_on_either_side() {
        // Partition: the interface's own enumeration, named bare and by
        // the interface; another's; a message received and one sent on
        // either side. Oracle: the XML above, worked by hand.
        let (protocol, tree) = tree();
        let a = &protocol.interfaces[0];
        let set = |argument, interface, enumeration| {
            typed(
                Site::Request("Set".to_owned()),
                argument,
                interface,
                enumeration,
            )
        };
        let told = typed(Site::Event("Told".to_owned()), "mode", "a", "Mode");
        assert_eq!(
            expected(a, Side::Server),
            [
                set("kind", "b", "Kind"),
                set("mode", "a", "Mode"),
                told.clone(),
                typed(Site::Method("told".to_owned()), "mode", "a", "Mode"),
            ]
        );
        assert_eq!(
            expected(a, Side::Client),
            [
                set("kind", "b", "Kind"),
                set("mode", "a", "Mode"),
                told,
                typed(Site::Method("set".to_owned()), "kind", "b", "Kind"),
                typed(Site::Method("set".to_owned()), "mode", "a", "Mode"),
            ]
        );
        for side in [Side::Server, Side::Client] {
            let path = format!("p/{}/a.rs", side.word());
            let read = generated(&tree[Path::new(&path)], "a").expect("read");
            assert_eq!(read, expected(a, side), "{path}");
        }
    }

    #[test]
    fn a_request_that_makes_an_object_is_read_from_the_server_s_making_enumeration() {
        // Partition: a request with an enumeration's argument that makes
        // an object, which a server's side writes in `Making`, never in
        // `Request` (as wl_shm_pool's create_buffer and wl_shm's format).
        // Oracle: the XML below, worked by hand.
        let protocol = crate::read(
            "<protocol name=\"q\"><interface name=\"pool\" version=\"1\">\
             <request name=\"make\"><arg name=\"id\" type=\"new_id\" interface=\"pool\"/>\
             <arg name=\"mode\" type=\"uint\" enum=\"mode\"/></request>\
             <enum name=\"mode\"><entry name=\"on\" value=\"0\"/></enum></interface>\
             </protocol>",
            "q.xml",
        )
        .expect("read");
        let source = Source {
            module: "q".to_owned(),
            file: "protocols/q.xml".to_owned(),
            protocol: protocol.clone(),
            sides: vec![Side::Server],
            interfaces: BTreeMap::new(),
        };
        let tree = crate::generate(&[source]).expect("generated");
        let text = &tree[Path::new("q/server/pool.rs")];
        assert!(text.contains("pub enum Making"), "{text}");
        let make = typed(Site::Request("Make".to_owned()), "mode", "pool", "Mode");
        assert_eq!(
            expected(&protocol.interfaces[0], Side::Server),
            std::slice::from_ref(&make)
        );
        assert_eq!(generated(text, "pool").expect("read"), [make]);
    }

    #[test]
    fn a_field_or_a_parameter_typed_by_another_enumeration_is_told_apart() {
        // Error guessing: the generator resolving a reference to the wrong
        // enumeration, in a field and in a parameter. Oracle: the model.
        let (protocol, tree) = tree();
        let a = &protocol.interfaces[0];
        for (side, from, to, wrong) in [
            (
                Side::Server,
                "kind: WEnum<b::Kind>",
                "kind: WEnum<Mode>",
                typed(Site::Request("Set".to_owned()), "kind", "a", "Mode"),
            ),
            (
                Side::Client,
                "kind: b::Kind)",
                "kind: Mode)",
                typed(Site::Method("set".to_owned()), "kind", "a", "Mode"),
            ),
        ] {
            let text = &tree[Path::new(&format!("p/{}/a.rs", side.word()))];
            assert!(text.contains(from), "{from} in {text}");
            let read = generated(&text.replacen(from, to, 1), "a").expect("read");
            assert_ne!(read, expected(a, side));
            assert!(read.contains(&wrong), "{read:?}");
        }
    }

    #[test]
    fn what_no_enumeration_types_is_passed_over() {
        // Partition: unit variants and other fields; a trait's impl, another
        // type's, an associated constant; the receiver; scalars, references,
        // generic arguments, a leading `::`, and a type parameter named as
        // an enumeration the file declares; beside them a bit field's
        // struct. Oracle: the rule of `generated`.
        let text = "pub enum Mode {} pub enum U {} pub struct Bits(u32);\n\
            pub enum Request { Gone, Set { size: u32, mode: WEnum<Mode> } }\n\
            pub enum Event {}\n\
            impl Resource for A { fn f(&self, mode: Mode) {} }\n\
            impl Mode { fn g(&self, mode: Mode) {} }\n\
            impl A {\n\
                const C: u32 = 1;\n\
                pub fn set<U>(&self, a: u32, b: &b::B, c: Option<Mode>, d: ::b::Kind, \
                    e: U, mode: Mode, kind: b::Kind, bits: Bits) {}\n\
            }";
        assert_eq!(
            generated(text, "a").expect("read"),
            [
                typed(Site::Request("Set".to_owned()), "mode", "a", "Mode"),
                typed(Site::Method("set".to_owned()), "bits", "a", "Bits"),
                typed(Site::Method("set".to_owned()), "kind", "b", "Kind"),
                typed(Site::Method("set".to_owned()), "mode", "a", "Mode"),
            ]
        );
    }

    #[test]
    fn a_file_not_as_the_generator_writes_a_side_is_refused_naming_the_part() {
        // Partition: one case for each refusal. Oracle: the generator's form
        // of a side file (src/messages.rs, src/object.rs).
        let side = |request: &str, method: &str| {
            format!("pub enum Request {{ {request} }} pub enum Event {{}} impl A {{ {method} }}")
        };
        let field = |ty: &str| side(&format!("Set {{ mode: {ty} }}"), "");
        let parameter = |parameter: &str| side("", &format!("fn f(&self, {parameter}) {{}}"));
        for (text, said) in [
            ("pub enum".to_owned(), "the text is no Rust file"),
            (
                "pub enum Event {} impl A {}".to_owned(),
                "the enumeration Request is not as the generator writes it",
            ),
            (
                "pub enum Request {} impl A {}".to_owned(),
                "the enumeration Event is not as the generator writes it",
            ),
            (
                "pub enum Request {} pub enum Event {} impl Resource for A {} impl B {}".to_owned(),
                "the impl of the interface's type is not as the generator writes it",
            ),
            (
                side("Set(u32)", ""),
                "a message's variant is not as the generator writes it",
            ),
            (
                field("WEnum"),
                "a field's enumeration is not as the generator writes it",
            ),
            (
                field("WEnum<'a>"),
                "a field's enumeration is not as the generator writes it",
            ),
            (
                field("WEnum<Mode, Mode>"),
                "a field's enumeration is not as the generator writes it",
            ),
            (
                field("WEnum<Vec<u8>>"),
                "a field's enumeration is not as the generator writes it",
            ),
            (
                field("WEnum<a::b::Mode>"),
                "a field's enumeration is not as the generator writes it",
            ),
            (
                parameter("(x, y): (u32, u32)"),
                "a parameter is not as the generator writes it",
            ),
            (
                parameter("mode: a::b::Mode"),
                "a parameter's type is not as the generator writes it",
            ),
        ] {
            match generated(&text, "a") {
                Ok(read) => panic!("read {text}: {read:?}"),
                Err(refusal) => assert_eq!(refusal.to_string(), said, "{text}"),
            }
        }
    }
}
