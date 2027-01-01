// SPDX-License-Identifier: Apache-2.0

//! R23.4 of the desktop's rulebook: Enter acts on what is typed.
//!
//! GTK says a search entry's text changed a delay after the last key and
//! its Enter and match keys at once, so a key quicker than the delay acts
//! on what was searched before. The kit's `atomos_desktop_kit::search::Search`
//! is the construction that makes that impossible: it searches what is
//! typed, where it was not searched yet, before a key acts. This rule
//! holds every crate to it.
//!
//! [`RULE`]: a search entry's search and its keys are joined through the
//! kit's `Search`, and nowhere else. In the code of every crate outside
//! its tests but the kit's search module, no method joins a search entry's
//! `search-changed`, `next-match` or `previous-match`
//! (`connect_search_changed`, `connect_next_match`,
//! `connect_previous_match`), in a macro's tokens too, and no string names
//! one of the three, which a join by name would; no `connect_activate`
//! joins the Enter of an entry the same file hands to `Search::new` -- the
//! entry as a path and its fields, a leading `&` or `*` and a trailing
//! `.get()` or `.clone()` aside -- which `Search::on_enter` joins; and no
//! interface definition under a crate's `data/` binds `search-changed` of
//! a `GtkSearchEntry`, or its `activate`, `next-match` or `previous-match`
//! where it binds no `changed`: a search on every change of the text, as
//! the Text Editor's language and encoding dialogs search, has what is
//! typed searched before any key, and is kept. A key that emits one of the
//! signals -- a shortcut's `signal(next-match)`, a button's
//! `emit_next_match` -- is no join, and is kept too.
//!
//! A file the rule cannot read is a finding (fail closed). What it cannot
//! see, said: an Enter joined by hand to an entry reached by another
//! expression than the one handed to `Search::new`, or joined in a macro's
//! tokens, which review holds.

use atomos_xml::{Bounds, Element, Spaces};
use syn::visit::{self, Visit};

use crate::syntax::{self, is_production, is_test, within_crate};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id, its number in the desktop's rulebook.
const ID: &str = "R23.4";

/// The crates the rule reads: every one.
const PLACES: &[&str] = &["crates/"];

/// The places that join a search entry, which the rule does not read --
/// and the rule's own source, whose cases write what it finds.
const THE_JOIN: &[&str] = &[
    "crates/atomos-conformance/src/search.rs",
    "crates/atomos-desktop-kit/src/search.rs",
];

/// The methods that join a search entry's signals, and the signal each
/// joins.
const JOINS: &[(&str, &str)] = &[
    ("connect_search_changed", "search-changed"),
    ("connect_next_match", "next-match"),
    ("connect_previous_match", "previous-match"),
];

/// The keys of a `GtkSearchEntry` an interface definition binds only
/// where it binds `changed` too, the search on every change of the text.
const KEYS: &[&str] = &["activate", "next-match", "previous-match"];

/// What a finding says, after what it found.
const INSTEAD: &str = "a search entry is joined through atomos_desktop_kit::search::Search, which \
                       searches what is typed before a key acts";

/// What an interface definition may make the rule hold: far beyond the
/// largest of the repository's (the Calculator's programming panel, about
/// 123 KB of 2,000 elements).
const DEFINITION: Bounds = Bounds {
    bytes: 4 * 1024 * 1024,
    depth: 64,
    elements: 65_536,
    attributes: 64,
    declarations: 16,
    text: 64 * 1024,
};

/// The namespaces of an interface definition the rule tells apart: none,
/// which GtkBuilder's elements are in, and any other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Space {
    /// No namespace.
    None,
    /// Any namespace.
    Other,
}

impl Spaces for Space {
    fn named(namespace: Option<&[u8]>) -> Self {
        namespace.map_or(Self::None, |_| Self::Other)
    }
}

/// A place in a file, and what is wrong there.
type Place = (usize, usize, String);

/// What joining `method` says, where it joins a search entry's signal.
fn joining(method: &str) -> Option<String> {
    JOINS
        .iter()
        .find(|(name, _)| *name == method)
        .map(|(_, signal)| format!("joins a search entry's {signal} by hand; {INSTEAD}"))
}

/// What a string says, where it names a search entry's signal.
fn naming(text: &str) -> Option<String> {
    JOINS
        .iter()
        .find(|(_, signal)| *signal == text)
        .map(|(_, signal)| format!("names a search entry's {signal}; {INSTEAD}"))
}

/// An expression as the rule compares entries -- a path, its fields, a
/// leading `&` or `*` and a trailing `.get()` or `.clone()` aside, as in
/// `&imp.search_entry` and `imp.search_entry.get()` -- or none where it
/// is another kind of expression, which the rule does not follow.
fn entry_of(expression: &syn::Expr) -> Option<String> {
    match expression {
        syn::Expr::Path(path) => Some(
            path.path
                .segments
                .iter()
                .map(|segment| segment.ident.to_string())
                .collect::<Vec<_>>()
                .join("::"),
        ),
        syn::Expr::Field(field) => {
            let member = match &field.member {
                syn::Member::Named(name) => name.to_string(),
                syn::Member::Unnamed(index) => index.index.to_string(),
            };
            entry_of(&field.base).map(|base| format!("{base}.{member}"))
        }
        syn::Expr::Reference(reference) => entry_of(&reference.expr),
        syn::Expr::Unary(syn::ExprUnary {
            op: syn::UnOp::Deref(_),
            expr,
            ..
        })
        | syn::Expr::Paren(syn::ExprParen { expr, .. }) => entry_of(expr),
        syn::Expr::MethodCall(call)
            if call.args.is_empty()
                && ["get", "clone"].contains(&call.method.to_string().as_str()) =>
        {
            entry_of(&call.receiver)
        }
        _ => None,
    }
}

/// Whether `function` is `Search::new`, however much of its path is
/// written.
fn is_search_new(function: &syn::Expr) -> bool {
    let syn::Expr::Path(path) = function else {
        return false;
    };
    let names: Vec<String> = path
        .path
        .segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect();
    names.ends_with(&["Search".to_owned(), "new".to_owned()])
}

/// The reader of a Rust file: every join of a search entry's signal by
/// hand outside its tests, the entries it hands to `Search::new` and the
/// Enters it joins.
#[derive(Default)]
struct Reader {
    /// What is wrong, where.
    places: Vec<Place>,
    /// The entries handed to `Search::new`.
    joined: Vec<String>,
    /// The entries whose Enter is joined by hand, where.
    entered: Vec<(String, usize, usize)>,
}

impl Reader {
    /// The finding `said` at `span`.
    fn found(&mut self, span: proc_macro2::Span, said: String) {
        let (line, column) = syntax::place(span);
        self.places.push((line, column, said));
    }

    /// Every join and every name of a signal in a macro's tokens.
    fn tokens(&mut self, stream: proc_macro2::TokenStream) {
        for token in stream {
            match &token {
                proc_macro2::TokenTree::Ident(ident) => {
                    if let Some(said) = joining(&ident.to_string()) {
                        self.found(ident.span(), said);
                    }
                }
                proc_macro2::TokenTree::Literal(literal) => {
                    if let Some(said) = syntax::string_value_of(&token).as_deref().and_then(naming)
                    {
                        self.found(literal.span(), said);
                    }
                }
                proc_macro2::TokenTree::Group(group) => self.tokens(group.stream()),
                proc_macro2::TokenTree::Punct(_) => {}
            }
        }
    }

    /// What is wrong in the file: its joins by hand, and its Enters joined
    /// by hand to an entry it hands to `Search::new`.
    fn places(mut self) -> Vec<Place> {
        for (entry, line, column) in self.entered {
            if self.joined.contains(&entry) {
                self.places.push((
                    line,
                    column,
                    format!(
                        "joins the Enter of {entry}, which Search::new joins, by hand; \
                         Search::on_enter joins it"
                    ),
                ));
            }
        }
        self.places.sort();
        self.places
    }
}

impl<'ast> Visit<'ast> for Reader {
    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        let method = call.method.to_string();
        if let Some(said) = joining(&method) {
            self.found(call.method.span(), said);
        } else if method == "connect_activate"
            && let Some(entry) = entry_of(&call.receiver)
        {
            let (line, column) = syntax::place(call.method.span());
            self.entered.push((entry, line, column));
        }
        visit::visit_expr_method_call(self, call);
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if is_search_new(&call.func)
            && let Some(entry) = call.args.first().and_then(entry_of)
        {
            self.joined.push(entry);
        }
        visit::visit_expr_call(self, call);
    }

    fn visit_lit_str(&mut self, literal: &'ast syn::LitStr) {
        if let Some(said) = naming(&literal.value()) {
            self.found(literal.span(), said);
        }
    }

    fn visit_attribute(&mut self, attribute: &'ast syn::Attribute) {
        // A documentation comment is a comment: it may name the signals.
        if !attribute.path().is_ident("doc") {
            visit::visit_attribute(self, attribute);
        }
    }

    fn visit_macro(&mut self, invoked: &'ast syn::Macro) {
        self.tokens(invoked.tokens.clone());
        visit::visit_macro(self, invoked);
    }

    fn visit_item(&mut self, item: &'ast syn::Item) {
        let attributes: &[syn::Attribute] = match item {
            syn::Item::Fn(function) => &function.attrs,
            syn::Item::Impl(block) => &block.attrs,
            syn::Item::Mod(module) => &module.attrs,
            _ => &[],
        };
        if !is_test(attributes) {
            visit::visit_item(self, item);
        }
    }

    fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
        if !is_test(&function.attrs) {
            visit::visit_impl_item_fn(self, function);
        }
    }
}

/// What `element` and every element inside it bind on a `GtkSearchEntry`
/// that acts on what was searched before: its `search-changed`, and a
/// key's signal where the entry searches on no `changed`.
fn bound(element: &Element<Space>, found: &mut Vec<String>) {
    if element.is(Space::None, "object") && element.attribute("class") == Some("GtkSearchEntry") {
        let entry = element.attribute("id").unwrap_or("without an id");
        let signals: Vec<&str> = element
            .all(Space::None, "signal")
            .filter_map(|signal| signal.attribute("name"))
            .collect();
        let at_once = signals.contains(&"changed");
        for name in signals {
            if name == "search-changed" {
                found.push(format!(
                    "binds search-changed of the GtkSearchEntry {entry}; {INSTEAD}, in code"
                ));
            } else if KEYS.contains(&name) && !at_once {
                found.push(format!(
                    "binds {name} of the GtkSearchEntry {entry}, which searches on no \
                     changed; {INSTEAD}, in code"
                ));
            }
        }
    }
    for child in &element.children {
        bound(child, found);
    }
}

/// Every place in the crates' code and interface definitions that joins
/// a search entry by hand.
fn check(tree: &Tree) -> Vec<Finding> {
    let finding = |path: &str, (line, column, message): Place| Finding {
        path: path.to_owned(),
        line,
        column,
        rule: ID,
        message,
    };
    let mut findings = Vec::new();
    for (path, bytes) in tree.under(PLACES) {
        if THE_JOIN.contains(&path) {
            continue;
        }
        if is_production(path) {
            match syntax::read(path, bytes, ID) {
                Err(unread) => findings.push(unread),
                Ok(file) => {
                    let mut reader = Reader::default();
                    reader.visit_file(&file);
                    findings.extend(
                        reader
                            .places()
                            .into_iter()
                            .map(|place| finding(path, place)),
                    );
                }
            }
        } else if syntax::has_extension(path, "ui") && within_crate(path).starts_with("data/") {
            match atomos_xml::read::<Space>(bytes, &DEFINITION) {
                Err(why) => findings.push(finding(
                    path,
                    (
                        0,
                        0,
                        format!(
                            "is no interface definition the rule can read: {}",
                            atomos_error::said(&why)
                        ),
                    ),
                )),
                Ok(root) => {
                    let mut found = Vec::new();
                    bound(&root, &mut found);
                    findings.extend(found.into_iter().map(|said| finding(path, (0, 0, said))));
                }
            }
        }
    }
    findings
}

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "a search entry's search and its keys are joined through the kit's search::Search, \
            so that Enter acts on what is typed",
    verifies: &[],
    // A construction (decision 0279): the kit's Search searches what is
    // typed before a key acts, and no other code joins a search entry.
    class: Class::Construction,
    set: Set::Lint,
    // A file's: each finding is a join in the Rust file or the interface
    // definition it is about.
    reach: Reach::File {
        kinds: &["rs", "ui"],
        context: &[],
    },
    places: PLACES,
    reads: Reads::Rust,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "an app's search joined by hand",
            files: &[(
                "crates/atomos-alpha/src/window/mod.rs",
                "fn f(entry: &gtk::SearchEntry) { entry.connect_search_changed(|_| {}); }",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/window/mod.rs",
                line: 1,
                says: "joins a search entry's search-changed by hand",
            }]),
        },
        Breaker {
            name: "a match's key joined by hand inside a macro",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "fn f(entry: &gtk::SearchEntry) {\n    \
                 glib::clone!(move || entry.connect_previous_match(|_| {}));\n}",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 2,
                says: "joins a search entry's previous-match by hand",
            }]),
        },
        Breaker {
            name: "a search joined by the signal's name",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "fn f(entry: &gtk::SearchEntry) {\n    \
                 entry.connect_closure(\"next-match\", false, glib::closure_local!(|| ()));\n}",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 2,
                says: "names a search entry's next-match",
            }]),
        },
        Breaker {
            name: "the Enter of an entry the kit joins, joined by hand",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "fn f(imp: &Imp) {\n    \
                 atomos_desktop_kit::search::Search::new(&imp.search_entry, |_| {});\n    \
                 imp.search_entry.get().connect_activate(|_| {});\n}",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 3,
                says: "joins the Enter of imp.search_entry, which Search::new joins, by hand",
            }]),
        },
        Breaker {
            name: "an interface definition that binds a search entry's search",
            files: &[(
                "crates/atomos-alpha/data/ui/window.ui",
                "<interface><template class=\"W\" parent=\"GtkBox\"><child>\
                 <object class=\"GtkSearchEntry\" id=\"search\">\
                 <signal name=\"search-changed\" handler=\"searched\"/>\
                 </object></child></template></interface>",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/data/ui/window.ui",
                line: 0,
                says: "binds search-changed of the GtkSearchEntry search",
            }]),
        },
        Breaker {
            name: "an interface definition that binds a search entry's Enter",
            files: &[(
                "crates/atomos-alpha/data/ui/window.ui",
                "<interface><object class=\"GtkSearchEntry\">\
                 <signal name=\"activate\" handler=\"entered\"/></object></interface>",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/data/ui/window.ui",
                line: 0,
                says: "binds activate of the GtkSearchEntry without an id, which searches on no changed",
            }]),
        },
        Breaker {
            name: "a file that does not parse",
            files: &[("crates/atomos-alpha/src/lib.rs", "fn f( {")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
        Breaker {
            name: "an interface definition that does not parse",
            files: &[(
                "crates/atomos-alpha/data/ui/window.ui",
                "<interface><object>",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/data/ui/window.ui",
                line: 0,
                says: "is no interface definition the rule can read",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "the kit's search module, which joins",
            files: &[(
                "crates/atomos-desktop-kit/src/search.rs",
                "fn f(entry: &gtk::SearchEntry) {\n    \
                 entry.connect_search_changed(|_| {});\n    \
                 entry.connect_activate(|_| {});\n}",
            )],
            links: &[],
        },
        Case {
            name: "searches joined through the kit, keys that emit, and joins in tests",
            files: &[
                (
                    "crates/atomos-alpha/src/lib.rs",
                    "//! Upstream joined `search-changed` by hand.\n\
                     /// Not `connect_search_changed`.\n\
                     fn f(imp: &Imp, button: &gtk::Button) {\n    \
                     let search = Search::new(&imp.search_entry, |_| {});\n    \
                     search.on_enter(|| {});\n    \
                     button.connect_activate(|_| {});\n    \
                     imp.other_entry.connect_activate(|_| {});\n    \
                     button.connect_clicked(glib::clone!(move |_| imp.search_entry.emit_next_match()));\n    \
                     let named = format!(\"{}\", \"search\");\n\
                     }\n\
                     #[cfg(test)]\nmod tests { fn g(e: &gtk::SearchEntry) { e.connect_search_changed(|_| {}); } }\n",
                ),
                (
                    "crates/atomos-alpha/tests/window.rs",
                    "fn f(entry: &gtk::SearchEntry) { entry.connect_search_changed(|_| {}); }",
                ),
                (
                    "crates/atomos-alpha/data/ui/window.ui",
                    "<interface><object class=\"GtkSearchEntry\" id=\"find\">\
                     <child><object class=\"GtkShortcutController\"><child>\
                     <object class=\"GtkShortcut\">\
                     <property name=\"action\">signal(next-match)</property>\
                     </object></child></object></child>\
                     <signal name=\"stop-search\" handler=\"stopped\"/></object>\
                     <object class=\"GtkButton\"><signal name=\"activate\" handler=\"a\"/>\
                     </object></interface>",
                ),
                (
                    "crates/atomos-alpha/data/ui/dialog.ui",
                    "<interface><object class=\"GtkSearchEntry\" id=\"filter\">\
                     <signal name=\"changed\" handler=\"filtered\"/>\
                     <signal name=\"activate\" handler=\"chosen\"/></object></interface>",
                ),
                (
                    "crates/atomos-alpha/tests/fixtures/window.ui",
                    "<interface><object class=\"GtkSearchEntry\">\
                     <signal name=\"activate\" handler=\"entered\"/></object></interface>",
                ),
            ],
            links: &[],
        },
    ]),
};

#[cfg(test)]
mod tests {
    use syn::visit::Visit;

    use super::{RULE, Reader, entry_of};

    /// An entry is compared as written, a field by its name or index, a
    /// leading `&` or `*`, parentheses and a trailing `.clone()` aside; a
    /// call is none the rule follows.
    #[test]
    fn entries_are_compared_as_written() {
        let entry = |text: &str| entry_of(&syn::parse_str(text).expect("an expression"));
        assert_eq!(
            entry("&*(self.0).search_entry.clone()").as_deref(),
            Some("self.0.search_entry")
        );
        assert_eq!(entry("entry()"), None);
    }

    /// A signal's name in a macro's tokens is found where it stands.
    #[test]
    fn a_name_in_a_macro_is_found() {
        let file: syn::File = syn::parse_str(
            "fn f() {\n    \
             glib::clone!(move || e.connect_closure(\"search-changed\", false, c));\n}",
        )
        .expect("a file");
        let mut reader = Reader::default();
        reader.visit_file(&file);
        let places = reader.places();
        assert_eq!(
            places,
            [(
                2,
                44,
                "names a search entry's search-changed; a search entry is joined through \
                 atomos_desktop_kit::search::Search, which searches what is typed before a key \
                 acts"
                    .to_owned()
            )]
        );
    }

    #[test]
    fn what_it_finds_says_where_and_why() {
        let said = |case: usize| {
            (RULE.check)(&RULE.breakers.all()[case].tree())
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            said(0),
            [
                "crates/atomos-alpha/src/window/mod.rs:1:40: joins a search entry's \
                 search-changed by hand; a search entry is joined through \
                 atomos_desktop_kit::search::Search, which searches what is typed before a key \
                 acts (R23.4)"
            ]
        );
        assert_eq!(
            said(3),
            [
                "crates/atomos-alpha/src/lib.rs:3:28: joins the Enter of imp.search_entry, \
                 which Search::new joins, by hand; Search::on_enter joins it (R23.4)"
            ]
        );
        assert_eq!(
            said(4),
            [
                "crates/atomos-alpha/data/ui/window.ui:0:0: binds search-changed of the \
                 GtkSearchEntry search; a search entry is joined through \
                 atomos_desktop_kit::search::Search, which searches what is typed before a key \
                 acts, in code (R23.4)"
            ]
        );
        assert_eq!(
            said(5),
            [
                "crates/atomos-alpha/data/ui/window.ui:0:0: binds activate of the \
                 GtkSearchEntry without an id, which searches on no changed; a search entry is joined through \
                 atomos_desktop_kit::search::Search, which searches what is typed before a key \
                 acts, in code (R23.4)"
            ]
        );
        assert!(said(7)[0].starts_with(
            "crates/atomos-alpha/data/ui/window.ui:0:0: is no interface definition the rule \
             can read: "
        ));
    }
}
