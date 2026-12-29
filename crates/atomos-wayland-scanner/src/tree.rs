// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The generated files: where each item goes, what each file opens with,
//! the imports it needs, and its formatting.
//!
//! The tree, under the directory the code goes in:
//!
//! ```text
//! mod.rs                       a module for each protocol
//! <protocol>/mod.rs            the protocol's description; its sides
//! <protocol>/interfaces.rs     each interface's table, for both sides
//! <protocol>/<side>/mod.rs     a module for each interface
//! <protocol>/<side>/<name>.rs  the interface's code for the side
//! ```
//!
//! A side is compiled where the crate's feature of its name is on, so a
//! compositor builds no client and a client no server.
//!
//! Each file opens with its licence and the word that it is generated, and
//! its imports are the ones its code names, in the three groups of
//! CONTRIBUTING.md §5d rule 25. The code is formatted by prettyplease,
//! which is a library: generating it runs no program (§3). prettyplease
//! keeps no blank lines, so one is put between the items of a file or an
//! `impl` and after its imports, as a person writes them. rustfmt does not
//! format the code again -- the crate's root declares the module
//! `#[rustfmt::skip]` -- so what is checked in is byte for byte what the
//! generator writes, whichever toolchain formats the rest.

use std::collections::BTreeSet;
use std::path::PathBuf;

use proc_macro2::{TokenStream, TokenTree};
use quote::quote;

use crate::documentation::{documented, inner, outer, sentence};
use crate::naming::ident;
use crate::protocol::Interface;
use crate::scope::{Index, Scope};
use crate::{Error, Side, Source, Tree};

/// The code of `sources`, generated together: each file's path, relative
/// to the directory the code goes in, and its text.
///
/// # Errors
///
/// [`Error`] where two protocols define one interface, a name refers to
/// nothing generated together, or a received message makes an object of
/// no named interface.
pub fn generate(sources: &[Source]) -> Result<Tree, Error> {
    for source in sources {
        listed(source)?;
    }
    let index = Index::of(sources)?;
    let mut tree = Tree::new();
    let documentation = inner("The Wayland protocols' code, generated from their XML.");
    let modules = sources.iter().map(|source| {
        let module = ident(&source.module);
        let summary = outer(&format!("The protocol `{}`.", source.protocol.name));
        quote! {
            #summary
            pub mod #module;
        }
    });
    let errors = errors(sources);
    let root = quote! {
        #documentation
        #(#modules)*
        #errors
    };
    file(
        &mut tree,
        PathBuf::from("mod.rs"),
        "the protocols' XML",
        root,
    )?;
    for source in sources {
        protocol(&mut tree, &index, source)?;
    }
    Ok(tree)
}

/// Every error the interfaces of `sources` define -- the entries of each
/// interface's enumeration `error`, in the XML's order -- as one table of
/// the interface, the value and the name the XML gives it, and the lookup
/// a compositor names an error it ended a client with by: the code of
/// `wl_display.error` alone says nothing to a person reading the journal.
fn errors(sources: &[Source]) -> TokenStream {
    let rows: Vec<TokenStream> = sources
        .iter()
        .flat_map(|source| &source.protocol.interfaces)
        .flat_map(|interface| {
            interface
                .enumerations
                .iter()
                .filter(|enumeration| enumeration.name == "error")
                .flat_map(move |enumeration| {
                    enumeration.entries.iter().map(move |entry| {
                        let name = &interface.name;
                        let value = crate::enumerations::literal(entry);
                        let word = &entry.name;
                        quote!((#name, #value, #word))
                    })
                })
        })
        .collect();
    let count = proc_macro2::Literal::usize_unsuffixed(rows.len());
    let table = outer(
        "Every error an interface defines, in the order the XML defines them: \
         the interface, the error's value -- the code `wl_display.error` \
         carries -- and its name, as the XML gives them.",
    );
    let lookup = outer(
        "The name the XML gives the error `code` of `interface`: `role` for \
         `xdg_wm_base`'s 0; none where the interface defines no such error.",
    );
    quote! {
        #table
        pub static ERRORS: [(&str, u32, &str); #count] = [#(#rows),*];

        #lookup
        #[must_use]
        pub fn error_word(interface: &str, code: u32) -> Option<&'static str> {
            ERRORS
                .iter()
                .find(|(named, value, _)| *named == interface && *value == code)
                .map(|(_, _, word)| *word)
        }
    }
}

/// Nothing, where every interface `source` lists for a side is one its
/// protocol defines.
fn listed(source: &Source) -> Result<(), Error> {
    for (side, listed) in &source.interfaces {
        if let Some(interface) = listed.iter().find(|name| {
            !source
                .protocol
                .interfaces
                .iter()
                .any(|interface| &&interface.name == name)
        }) {
            return Err(Error::Unlisted {
                module: source.module.clone(),
                side: *side,
                interface: interface.clone(),
            });
        }
    }
    Ok(())
}

fn protocol(tree: &mut Tree, index: &Index<'_>, source: &Source) -> Result<(), Error> {
    let directory = PathBuf::from(&source.module);
    let origin = format!("`{}`", source.file);
    let notes = [format!(
        "The protocol `{}`, from its XML `{}`.",
        source.protocol.name, source.file
    )];
    let documentation = inner(&documented(
        source.protocol.description.as_ref(),
        None,
        &notes,
    ));
    let interfaces_summary = outer("Each interface's table, for both sides.");
    let sides = source.sides.iter().map(|side| {
        let module = ident(side.word());
        let feature = side.word();
        let summary = outer(&format!(
            "The {} side, with the feature `{feature}`.",
            side.word()
        ));
        quote! {
            #summary
            #[cfg(feature = #feature)]
            pub mod #module;
        }
    });
    let root = quote! {
        #documentation
        #interfaces_summary
        pub mod interfaces;
        #(#sides)*
    };
    file(tree, directory.join("mod.rs"), &origin, root)?;

    let documentation = inner(&format!(
        "The tables of `{}`'s interfaces, which the backend reads their messages by.",
        source.protocol.name
    ));
    let tables = crate::interfaces::generated(index, source)?;
    let mut named = BTreeSet::new();
    names(&tables, &mut named);
    let uses = TABLE_IMPORTS
        .iter()
        .filter(|name| named.contains(**name))
        .map(|name| {
            let name = ident(name);
            quote!(use wayland_backend::protocol::#name;)
        });
    let body = quote! {
        #documentation
        #(#uses)*
        #tables
    };
    file(tree, directory.join("interfaces.rs"), &origin, body)?;

    for side in &source.sides {
        side_tree(tree, index, source, *side, &origin)?;
    }
    Ok(())
}

fn side_tree(
    tree: &mut Tree,
    index: &Index<'_>,
    source: &Source,
    side: Side,
    origin: &str,
) -> Result<(), Error> {
    let directory = PathBuf::from(&source.module).join(side.word());
    let interfaces: Vec<&Interface> = source
        .protocol
        .interfaces
        .iter()
        .filter(|interface| source.generates(side, &interface.name))
        .collect();
    let documentation = inner(&format!(
        "`{}`'s {} side: a module for each interface.",
        source.protocol.name,
        side.word()
    ));
    let modules = interfaces.iter().map(|interface| {
        let module = ident(&interface.name);
        let summary = outer(&summary(interface));
        quote! {
            #summary
            pub mod #module;
        }
    });
    let body = quote! {
        #documentation
        #(#modules)*
    };
    file(tree, directory.join("mod.rs"), origin, body)?;
    for interface in interfaces {
        let scope = Scope::of(index, side, interface);
        let items = match side {
            Side::Server => crate::server::generated(&scope)?,
            Side::Client => crate::client::generated(&scope)?,
        };
        let documentation = inner(&format!(
            "{}\n\n`{}` version {}, as a {} speaks it.",
            summary(interface),
            interface.name,
            interface.version,
            side.word()
        ));
        let imports = imports(&items, side, &scope.imported());
        let allowances = allowances(interface);
        let body = quote! {
            #documentation
            #allowances
            #imports
            #items
        };
        file(
            tree,
            directory.join(format!("{}.rs", interface.name)),
            origin,
            body,
        )?;
    }
    Ok(())
}

/// What an interface's file allows of Clippy, where an enumeration of its
/// messages has two or more: `large_enum_variant`, as each variant is as
/// large as the arguments the protocol gives the message -- which only a
/// build can measure, against a layout of `wayland-server`'s -- and boxing
/// the larger ones would change how every handler reads them; and
/// `too_many_lines`, as reading and writing the messages is one `match`
/// with an arm for each, as many as the protocol gives. Allowed, not
/// expected: a file whose variants are near each other's size, or whose
/// messages are few, does not set them off.
fn allowances(interface: &Interface) -> TokenStream {
    let mut allowed = if interface.requests.len() > 1 || interface.events.len() > 1 {
        quote! {
            #![allow(
                clippy::large_enum_variant,
                reason = "each message's variant is as large as the arguments the protocol gives it"
            )]
            #![allow(
                clippy::too_many_lines,
                reason = "reading and writing the messages is one match with an arm for each the protocol gives"
            )]
        }
    } else {
        TokenStream::new()
    };
    if letter_apart(interface) {
        allowed.extend(quote! {
            #![allow(
                clippy::similar_names,
                reason = "the protocol names the arguments, two of a message a letter apart"
            )]
        });
    }
    allowed
}

/// Whether two arguments of one of `interface`'s messages are named a
/// letter apart inside their names ([`inside_a_letter_apart`]):
/// relative-pointer's `dx_unaccel` and `dy_unaccel`, which Clippy's
/// `similar_names` takes for a slip of the pen wherever the generated code
/// binds them. Allowed, not expected, where they are.
fn letter_apart(interface: &Interface) -> bool {
    interface
        .requests
        .iter()
        .chain(&interface.events)
        .any(|message| {
            message.arguments.iter().enumerate().any(|(index, one)| {
                message
                    .arguments
                    .iter()
                    .skip(index + 1)
                    .any(|other| inside_a_letter_apart(&one.name, &other.name))
            })
        })
}

/// Whether `one` and `other`, three letters long or more, differ in one
/// letter alone, and not in their last: `dx_unaccel` and `dy_unaccel`.
/// Names a last letter apart, `hotspot_x` and `hotspot_y`, and shorter
/// ones, `dx` and `dy`, Clippy's `similar_names` lets pass, as the
/// generated code of `wl_pointer` shows.
fn inside_a_letter_apart(one: &str, other: &str) -> bool {
    let differing: Vec<usize> = one
        .bytes()
        .zip(other.bytes())
        .enumerate()
        .filter(|(_, (mine, theirs))| mine != theirs)
        .map(|(index, _)| index)
        .collect();
    one.len() == other.len()
        && one.len() >= 3
        && differing.len() == 1
        && differing != [one.len() - 1]
}

/// An interface's summary, as a sentence of documentation.
fn summary(interface: &Interface) -> String {
    interface.description.as_ref().map_or_else(
        || format!("`{}`", interface.name),
        |description| sentence(&description.summary),
    )
}

/// A file of `body`, formatted, after its header.
///
/// The text is parsed again as written: tokens that are Rust can still be
/// formatted as text that is none -- a documentation string with a lone
/// carriage return becomes a comment rustc refuses -- and the generator
/// never hands on a file that does not build.
fn file(tree: &mut Tree, path: PathBuf, origin: &str, body: TokenStream) -> Result<(), Error> {
    let text = syn::parse2::<syn::File>(body)
        .map(|parsed| {
            format!(
                "{}{}",
                header(origin),
                spaced(&prettyplease::unparse(&parsed))
            )
        })
        .and_then(|text| syn::parse_file(&text).map(|_| text))
        .map_err(|cause| Error::Unformatted {
            path: path.clone(),
            cause,
        })?;
    tree.insert(path, text);
    Ok(())
}

/// What every generated file opens with: the mark `@generated` in its
/// third line, which ci/generated.tsv's rule reads (C-GENERATED-1).
fn header(origin: &str) -> String {
    format!(
        "// SPDX-License-Identifier: Apache-2.0\n\
         //\n\
         // @generated by atomos-wayland-scanner from {origin}, under\n\
         // the MIT licence, whose notice is in this crate's ATTRIBUTION.md.\n\
         // Never edited by hand: ci/generated.tsv names the command that writes it.\n\n"
    )
}

/// The names of `wayland_backend::protocol` the tables may name.
const TABLE_IMPORTS: &[&str] = &[
    "ANONYMOUS_INTERFACE",
    "AllowNull",
    "ArgumentType",
    "Interface",
    "MessageDesc",
];

/// The name of the protocols' crate's own string type, which a module
/// imports from its crate's root where a message carries a string.
pub(crate) const STRING: &str = "WireString";

/// The names an interface's module imports, on either side -- those of
/// [`IMPORTS`] and the crate's own string type: no item of the module may
/// take one.
pub(crate) fn imported() -> impl Iterator<Item = &'static str> {
    IMPORTS
        .iter()
        .map(|&(name, _, _)| name)
        .chain(std::iter::once(STRING))
}

/// The imports a side's code may name, each by the one name the code uses:
/// those of the standard library, then those of other crates.
const IMPORTS: &[(&str, &str, &[Side])] = &[
    ("Arc", "std::sync::Arc", &[Side::Server, Side::Client]),
    ("BitAnd", "std::ops::BitAnd", &[Side::Server, Side::Client]),
    ("BitOr", "std::ops::BitOr", &[Side::Server, Side::Client]),
    (
        "BitOrAssign",
        "std::ops::BitOrAssign",
        &[Side::Server, Side::Client],
    ),
    (
        "BorrowedFd",
        "std::os::unix::io::BorrowedFd",
        &[Side::Server, Side::Client],
    ),
    (
        "CString",
        "std::ffi::CString",
        &[Side::Server, Side::Client],
    ),
    (
        "OwnedFd",
        "std::os::unix::io::OwnedFd",
        &[Side::Server, Side::Client],
    ),
    (
        "Argument",
        "wayland_backend::protocol::Argument",
        &[Side::Server, Side::Client],
    ),
    (
        "Interface",
        "wayland_backend::protocol::Interface",
        &[Side::Server, Side::Client],
    ),
    (
        "Message",
        "wayland_backend::protocol::Message",
        &[Side::Server, Side::Client],
    ),
    (
        "WEnum",
        "wayland_backend::protocol::WEnum",
        &[Side::Server, Side::Client],
    ),
    (
        "same_interface",
        "wayland_backend::protocol::same_interface",
        &[Side::Server, Side::Client],
    ),
    (
        "InvalidId",
        "atomos_wayland_server::InvalidId",
        &[Side::Server],
    ),
    (
        "ObjectId",
        "atomos_wayland_server::ObjectId",
        &[Side::Server],
    ),
    (
        "WeakHandle",
        "atomos_wayland_server::WeakHandle",
        &[Side::Server],
    ),
    (
        "InvalidId",
        "wayland_backend::client::InvalidId",
        &[Side::Client],
    ),
    (
        "ObjectData",
        "wayland_backend::client::ObjectData",
        &[Side::Client],
    ),
    (
        "ObjectId",
        "wayland_backend::client::ObjectId",
        &[Side::Client],
    ),
    (
        "WeakBackend",
        "wayland_backend::client::WeakBackend",
        &[Side::Client],
    ),
    (
        "SmallVec",
        "wayland_backend::smallvec::SmallVec",
        &[Side::Server, Side::Client],
    ),
    (
        "smallvec",
        "wayland_backend::smallvec::smallvec",
        &[Side::Server, Side::Client],
    ),
    ("Connection", "wayland_client::Connection", &[Side::Client]),
    ("Dispatch", "wayland_client::Dispatch", &[Side::Client]),
    (
        "DispatchError",
        "wayland_client::DispatchError",
        &[Side::Client],
    ),
    ("Proxy", "wayland_client::Proxy", &[Side::Client]),
    (
        "QueueHandle",
        "wayland_client::QueueHandle",
        &[Side::Client],
    ),
    ("Weak", "wayland_client::Weak", &[Side::Client]),
    ("Unread", "atomos_wayland_server::Unread", &[Side::Server]),
    (
        "DisplayHandle",
        "atomos_wayland_server::DisplayHandle",
        &[Side::Server],
    ),
    ("New", "atomos_wayland_server::New", &[Side::Server]),
    ("Client", "atomos_wayland_server::Client", &[Side::Server]),
    (
        "DataInit",
        "atomos_wayland_server::DataInit",
        &[Side::Server],
    ),
    ("Kept", "atomos_wayland_server::Kept", &[Side::Server]),
    ("Make", "atomos_wayland_server::Make", &[Side::Server]),
    ("Parsed", "atomos_wayland_server::Parsed", &[Side::Server]),
    ("Permit", "atomos_wayland_server::Permit", &[Side::Server]),
    ("Served", "atomos_wayland_server::Served", &[Side::Server]),
    ("Taken", "atomos_wayland_server::Taken", &[Side::Server]),
    (
        "Resource",
        "atomos_wayland_server::Resource",
        &[Side::Server],
    ),
    (
        "ResourceData",
        "atomos_wayland_server::ResourceData",
        &[Side::Server],
    ),
    ("Weak", "atomos_wayland_server::Weak", &[Side::Server]),
];

/// The `use` items of a file: the names `items` uses of the libraries,
/// for `side`, then `imported`, the other interfaces' modules and the
/// tables the scope named. The names of one module are imported together,
/// and the modules in order, as rustfmt orders them.
fn imports(items: &TokenStream, side: Side, imported: &[(Vec<String>, String)]) -> TokenStream {
    let mut named = BTreeSet::new();
    names(items, &mut named);
    let mut modules: std::collections::BTreeMap<Vec<String>, BTreeSet<String>> =
        std::collections::BTreeMap::new();
    let libraries = IMPORTS
        .iter()
        .filter(|(name, _, sides)| sides.contains(&side) && named.contains(*name))
        .filter_map(|(_, path, _)| path.rsplit_once("::"))
        .map(|(module, name)| {
            (
                module.split("::").map(str::to_owned).collect(),
                name.to_owned(),
            )
        });
    for (module, name) in libraries.chain(imported.iter().cloned()) {
        modules.entry(module).or_default().insert(name);
    }
    let (own, foreign): (Vec<_>, Vec<_>) = modules
        .into_iter()
        .partition(|(module, _)| module.first().is_some_and(|first| first == "crate"));
    // The standard library's first, whatever the other crates' names: the
    // groups of CONTRIBUTING.md section 5d rule 25.
    let (standard, others): (Vec<_>, Vec<_>) = foreign
        .into_iter()
        .partition(|(module, _)| module.first().is_some_and(|first| first == "std"));
    let uses = standard
        .into_iter()
        .chain(others)
        .chain(own)
        .map(|(module, names)| {
            let module = module.iter().map(|part| ident(part));
            let members: Vec<_> = names.iter().map(|name| ident(name)).collect();
            if let [member] = members.as_slice() {
                quote!(use #(#module::)* #member;)
            } else {
                quote!(use #(#module::)* {#(#members),*};)
            }
        });
    quote!(#(#uses)*)
}

/// Every identifier in `tokens`, at any depth.
fn names(tokens: &TokenStream, named: &mut BTreeSet<String>) {
    for token in tokens.clone() {
        match token {
            TokenTree::Ident(name) => {
                named.insert(name.to_string());
            }
            TokenTree::Group(group) => names(&group.stream(), named),
            TokenTree::Punct(_) | TokenTree::Literal(_) => {}
        }
    }
}

/// The group of CONTRIBUTING.md §5d rule 25 an import line is in: the
/// standard library's, another crate's, this crate's.
fn group(line: &str) -> Option<u8> {
    let path = line.strip_prefix("use ")?;
    Some(if path.starts_with("std::") {
        0
    } else if path.starts_with("crate::") {
        2
    } else {
        1
    })
}

/// What starts an item, an `impl`'s member or its documentation.
const ITEM_STARTS: &[&str] = &[
    "///", "#[", "pub ", "pub(", "impl", "fn ", "const ", "static ", "type ", "enum ", "struct ",
    "mod ",
];

/// prettyplease's text with blank lines where a person puts them: after
/// the module's documentation, between the groups of imports and after
/// them, and between two items or members at one level.
fn spaced(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + text.len() / 16);
    let mut previous: Option<&str> = None;
    for line in text.lines() {
        if previous.is_some_and(|before| blank_between(before, line)) {
            out.push('\n');
        }
        out.push_str(line);
        out.push('\n');
        previous = Some(line);
    }
    out
}

/// Whether a blank line goes between `before` and `line`.
fn blank_between(before: &str, line: &str) -> bool {
    if before.is_empty() || line.is_empty() {
        return false;
    }
    if before.starts_with("//!") {
        return !line.starts_with("//!");
    }
    match (group(before), group(line)) {
        (Some(left), Some(right)) => return left != right,
        (Some(_), None) => return true,
        (None, _) => {}
    }
    let indentation = |text: &str| text.len() - text.trim_start().len();
    let (closed, opened) = (before.trim_start(), line.trim_start());
    !closed.starts_with("//")
        && indentation(before) == indentation(line)
        && (closed.ends_with('}') || closed.ends_with(';'))
        && ITEM_STARTS.iter().any(|start| opened.starts_with(start))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use quote::quote;

    use super::{allowances, blank_between, file, inside_a_letter_apart, spaced};
    use crate::{Error, Tree};

    /// Verifies: M22.373. Technique: equivalence partitioning. Oracle:
    /// Clippy's `similar_names` on the generated code -- it flags
    /// relative-pointer's `dx_unaccel` and `dy_unaccel`, and lets
    /// `wl_pointer`'s `hotspot_x` and `hotspot_y` pass.
    #[test]
    fn names_a_letter_apart_inside_are_told_from_the_rest() {
        assert!(inside_a_letter_apart("dx_unaccel", "dy_unaccel"));
        for (one, other) in [
            ("hotspot_x", "hotspot_y"),
            ("dx", "dy"),
            ("width", "height"),
            ("surface", "surface"),
            ("serial", "serials"),
            ("sx_a", "sy_b"),
        ] {
            assert!(!inside_a_letter_apart(one, other), "{one} {other}");
        }
    }

    /// Verifies: M22.373. Technique: equivalence partitioning. Oracle:
    /// Clippy's `similar_names` on the generated code.
    ///
    /// An interface whose message has two arguments a letter apart inside
    /// their names allows `similar_names`; one whose arguments are not, does
    /// not.
    #[test]
    fn an_interface_with_arguments_a_letter_apart_allows_similar_names() {
        let allowed = |arguments: &str| {
            let text = format!(
                "<?xml version=\"1.0\"?>\n<protocol name=\"p\">\n\
                 <interface name=\"i\" version=\"1\"><event name=\"e\">{arguments}</event></interface>\n\
                 </protocol>\n"
            );
            let protocol = crate::read(&text, "p.xml").expect("the protocol read");
            let interface = protocol.interfaces.first().expect("an interface");
            allowances(interface).to_string().contains("similar_names")
        };
        assert!(allowed(
            "<arg name=\"dx_unaccel\" type=\"fixed\"/><arg name=\"dy_unaccel\" type=\"fixed\"/>"
        ));
        assert!(!allowed(
            "<arg name=\"hotspot_x\" type=\"int\"/><arg name=\"hotspot_y\" type=\"int\"/>"
        ));
    }

    #[test]
    fn tokens_that_are_no_rust_file_are_the_generator_s_fault_and_said() {
        let mut tree = Tree::new();
        let refused = file(&mut tree, PathBuf::from("a.rs"), "here", quote!(fn));
        assert!(
            matches!(refused, Err(Error::Unformatted { ref path, .. }) if path == &PathBuf::from("a.rs")),
            "{refused:?}"
        );
        assert!(tree.is_empty());
    }

    #[test]
    fn tokens_formatted_as_text_that_is_no_rust_are_refused_too() {
        let mut tree = Tree::new();
        let refused = file(
            &mut tree,
            PathBuf::from("b.rs"),
            "here",
            quote!(
                #[doc = "a\rb"]
                pub struct S;
            ),
        );
        assert!(
            matches!(refused, Err(Error::Unformatted { ref path, .. }) if path == &PathBuf::from("b.rs")),
            "{refused:?}"
        );
        assert!(tree.is_empty());
    }

    #[test]
    fn imports_are_grouped_and_set_apart() {
        let text = "//! A module.\nuse std::sync::Arc;\nuse atomos_wayland_server::New;\nuse crate::a::b;\npub struct S;\n";
        assert_eq!(
            spaced(text),
            "//! A module.\n\nuse std::sync::Arc;\n\nuse atomos_wayland_server::New;\n\nuse crate::a::b;\n\npub struct S;\n"
        );
    }

    #[test]
    fn items_at_one_level_are_set_apart() {
        assert!(blank_between("}", "impl A {}"));
        assert!(blank_between("    }", "    #[inline]"));
        assert!(blank_between("pub const A: u32 = 1;", "/// B."));
        assert!(!blank_between("    }", "}"), "a closing brace closes");
        assert!(
            !blank_between("        Destroy,", "        /// Next."),
            "variants stay together"
        );
        assert!(
            !blank_between("    let a = 1;", "    let b = 2;"),
            "statements stay together"
        );
        assert!(!blank_between("//! a", "//! b"));
        assert!(
            !blank_between("    /// so;", "    ///"),
            "documentation stays together"
        );
        assert!(
            !blank_between("", "pub struct S;"),
            "a blank line is there already"
        );
    }
}
