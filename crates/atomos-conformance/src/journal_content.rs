// SPDX-License-Identifier: Apache-2.0

//! §12d, no entry holds a person's content (REQ-SEC-250): no program of a
//! person's session says a path, a window's or a document's title, a
//! file's name or address, or a name a person gave in an entry of the
//! journal.
//!
//! The journal is read by administrators, shipped off the machine and kept
//! for the security evidence's period; a document's name, a path below a
//! person's home, a window's title and a name the person gave are the
//! person's own, and stand in no entry at any priority (the owner's
//! D-20261225-0413 as the coordinator reads it for the journal). A program
//! says what happened -- that a document did not open, by the error's kind
//! -- never whose or which.
//!
//! [`RULE`]: in the code of every crate of the person's session -- a member
//! the domain table places in the desktop's apps or its session
//! (`desktop/apps/...`, `desktop/session/...`), by its folder or its
//! declaration ([`domains::declared`]) --, its tests aside (an item, or a
//! function of an `impl`, a test's attribute marks, and a module's tests
//! kept in their own file, `tests.rs`), a call of a journal's writer
//! ([`is_a_writer`]: the desktop kit's `journal::say`, `journal::failed`,
//! `journal::failed_if` and `journal::failure`; every function or method
//! named `say`, as `atomos_journal::say` and a service's own `say(journal,
//! ...)` are; a method `record`, as a journal records an entry) whose
//! arguments
//!
//! - read one of [`REVEALING`]'s methods: `path.display()`,
//!   `window.title()`, `file.uri()`, `file.basename()`,
//!   `path.file_name()`, `name.to_string_lossy()`;
//! - capture one of [`CAPTURED`]'s names in a format string:
//!   `"{path}"`, `"{uri:?}"`, `"{name}"`, `"{title}"`;
//! - or hand one of those names to a format as an argument of its own:
//!   `format!("{}", path)`,
//!
//! written in the call or in a macro among its arguments. The call is
//! found in a macro's body too, as `glib::clone!` holds a closure's, since
//! the rule reads the file's tokens. Each finding is at the method's name,
//! the string or the argument, and says what the call writes and what to
//! say instead. A value of a name the rule does not know -- a bus's peer,
//! a unit -- is named for what it is (`{peer}`, `{unit}`), which is the
//! reader's word too.
//!
//! The rule reads the plain case: the value written into the say. What it
//! cannot see, which review holds and the desktop's QEMU round
//! (`a_document_s_name_is_in_no_entry_of_the_journal_however_it_is_handled`)
//! proves at run time for what it handles: a person's value under another
//! name, a variable made before the call, an error whose text formats a
//! path (an error keeps a path as a field its text does not format,
//! §12d), and a foreign library's text, which the kit's `failure` says by
//! its code's name alone. The typed fields that make it a construction,
//! diagnosticdetail's `field::Personal`, end this interim rule's reach.

use std::collections::BTreeSet;

use proc_macro2::{Delimiter, Span, TokenStream, TokenTree};
use syn::spanned::Spanned as _;

use crate::secrets::is_tests;
use crate::syntax::{self, is_production, place};
use crate::{Case, Class, Finding, Reach, Rule, Set, Tree, domains};

/// The id of the rule (decision 0279), of §12d.
const ID: &str = "C-JOURNAL-2";

/// The workspace's manifest, whose members' places tell the crates of the
/// person's session, and the crates.
const PLACES: &[&str] = &["Cargo.toml", "crates/"];

/// The desktop's groups whose crates run in a person's session.
const SESSION: [&str; 2] = ["apps", "session"];

/// The desktop kit's functions that write an entry, or the text of one,
/// named through its `journal` module.
const SAYINGS: [&str; 4] = ["say", "failed", "failed_if", "failure"];

/// The methods whose value is a person's content, and what it is, as a
/// finding says it.
const REVEALING: [(&str, &str); 6] = [
    ("display", "a path"),
    ("title", "a window's or a document's title"),
    ("uri", "a file's address"),
    ("basename", "a file's name"),
    ("file_name", "a file's name"),
    ("to_string_lossy", "a path's or a name's text"),
];

/// The names whose value is a person's content where a format captures
/// them, or takes them as an argument, and what it is, as a finding says
/// it.
const CAPTURED: [(&str, &str); 4] = [
    ("path", "a path"),
    ("uri", "a file's address"),
    ("name", "a name"),
    ("title", "a title"),
];

/// The workspace's manifest the cases hold: an app, a service of the
/// session, a crate of the machine, and an app after the move.
const ROOT: &str = "[workspace]\nmembers = [\"crates/atomos-viewer\", \"crates/atomos-trashd\", \
                    \"crates/atomos-printd\", \"crates/desktop/apps/viewer/atomos-shower\"]\n";

/// An app's manifest, placed by its declaration.
const VIEWER: &str = "[package]\nname = \"atomos-viewer\"\n\n[package.metadata.atomos]\ndomain = \
                      \"desktop/apps/viewer\"\n";

/// A session service's manifest.
const TRASHD: &str = "[package]\nname = \"atomos-trashd\"\n\n[package.metadata.atomos]\ndomain = \
                      \"desktop/session/portal\"\n";

/// A machine's service's manifest, of no session.
const PRINTD: &str = "[package]\nname = \"atomos-printd\"\n\n[package.metadata.atomos]\ndomain = \
                      \"machine\"\n";

/// An app's manifest after the move, its folder its place.
const SHOWER: &str = "[package]\nname = \"atomos-shower\"\n";

/// An app's journal call as the cases write it, around what it says.
const APP: &str = "crates/atomos-viewer/src/window.rs";

/// The workspace of the cases, around the file each judges.
const WORKSPACE: [(&str, &str); 5] = [
    ("Cargo.toml", ROOT),
    ("crates/atomos-viewer/Cargo.toml", VIEWER),
    ("crates/atomos-trashd/Cargo.toml", TRASHD),
    ("crates/atomos-printd/Cargo.toml", PRINTD),
    (
        "crates/desktop/apps/viewer/atomos-shower/Cargo.toml",
        SHOWER,
    ),
];

/// §12d.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    paragraph: "\u{a7}12d",
    holds: "no entry holds a person's content: a journal's writer in a crate of the person's \
            session reads no path, title, file's name or address, and captures no path, uri, \
            name or title",
    // A security invariant (decision 0279): no person's content in an
    // entry of the journal, the property of §12d itself.
    class: Class::Security,
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    check,
    breakers: &[
        Case {
            name: "an app's path displayed in a warning",
            files: &[
                WORKSPACE[0],
                WORKSPACE[1],
                (
                    APP,
                    "fn opened(path: &Path) {\n    journal::say(Priority::Warning, \
                     &format!(\"{} did not open\", path.display()));\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a window's title beside an error, the kit named by its whole path",
            files: &[
                WORKSPACE[0],
                WORKSPACE[1],
                (
                    APP,
                    "fn closed(window: &Window, error: &Error) {\n    \
                     atomos_desktop_kit::journal::failed(Priority::Warning, \
                     &window.title().unwrap_or_default(), error);\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a file's address said in a closure a macro holds",
            files: &[
                WORKSPACE[0],
                WORKSPACE[1],
                (
                    APP,
                    "fn connect(button: &Button, file: &File) {\n    \
                     button.connect_clicked(glib::clone!(#[strong] file, move |_| {\n        \
                     journal::say(Priority::Info, &format!(\"sent {}\", file.uri()));\n    \
                     }));\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "an app placed by its folder, its file's name in an error's text",
            files: &[
                WORKSPACE[0],
                WORKSPACE[4],
                (
                    "crates/desktop/apps/viewer/atomos-shower/src/lib.rs",
                    "fn read(path: &Path) -> String {\n    journal::failure(\n        \
                     &path.file_name().unwrap_or_default().to_string_lossy(),\n        \
                     &Unread,\n    )\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a session service's own say capturing a name and an address",
            files: &[
                WORKSPACE[0],
                WORKSPACE[2],
                (
                    "crates/atomos-trashd/src/service.rs",
                    "fn trashed(journal: &mut impl Journal, app: &str, name: &str, \
                     uri: &str) {\n    say(journal, Priority::Info, \
                     format_args!(\"{app} trashed a file, as {name}\"));\n    \
                     atomos_journal::say(Priority::Info, &format!(\"{uri:?} is gone\"));\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a method that says, handed a path as a format's argument",
            files: &[
                WORKSPACE[0],
                WORKSPACE[2],
                (
                    "crates/atomos-trashd/src/store.rs",
                    "fn read(&self, path: &Path) {\n    \
                     self.journal.say(Priority::Info, format!(\"read {}\", &path));\n}\n",
                ),
            ],
            links: &[],
        },
    ],
    passers: &[
        Case {
            name: "an app that says what happened, never which, and shows the person the file",
            files: &[
                WORKSPACE[0],
                WORKSPACE[1],
                (
                    APP,
                    "fn opened(path: &Path, label: &Label, window: &Window) {\n    \
                     label.set_text(&path.display().to_string());\n    \
                     operations::failed(window, &[&path.display().to_string()]);\n    \
                     journal::say(Priority::Warning, \"a document did not open\");\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a machine's service, of no session, saying its own file",
            files: &[
                WORKSPACE[0],
                WORKSPACE[3],
                (
                    "crates/atomos-printd/src/main.rs",
                    "fn read(path: &Path) {\n    journal::say(Priority::Info, \
                     &format!(\"read {}\", path.display()));\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "an app's tests: a module, a function of an impl, a tests.rs and its test target",
            files: &[
                WORKSPACE[0],
                WORKSPACE[1],
                (
                    APP,
                    "fn f() {}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn said() {\n        \
                     journal::say(Priority::Info, &format!(\"{}\", PATH.display()));\n    }\n}\n",
                ),
                (
                    "crates/atomos-viewer/tests/window.rs",
                    "#[test]\nfn said() {\n    journal::say(Priority::Info, \
                     &format!(\"{}\", PATH.display()));\n}\n",
                ),
                (
                    "crates/atomos-viewer/src/pipeline/tests.rs",
                    "#[test]\nfn said() {\n    journal::say(Priority::Info, \
                     &format!(\"{path}\"));\n}\n",
                ),
                (
                    "crates/atomos-viewer/src/pipeline/mod.rs",
                    "impl Pipeline {\n    #[cfg(test)]\n    fn said(path: &Path) {\n        \
                     journal::say(Priority::Info, &format!(\"{}\", path.display()));\n    \
                     }\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a reply named failed, a peer of the bus, an escaped brace and a name's length",
            files: &[
                WORKSPACE[0],
                WORKSPACE[2],
                (
                    "crates/atomos-trashd/src/service.rs",
                    "fn left(journal: &mut impl Journal, peer: &str, name: &str) -> Reply {\n    \
                     say(journal, Priority::Info, format_args!(\"{peer} left the bus\"));\n    \
                     say(journal, Priority::Info, format_args!(\"{{name}} is {}\", \
                     name.len()));\n    fn say(journal: &mut impl Journal, priority: Priority, \
                     text: Arguments) {}\n    \
                     Reply::failed(&format!(\"{INTERFACE}.{name}\"), parameters)\n}\n",
                ),
            ],
            links: &[],
        },
    ],
};

/// The directories of the crates of the person's session in `tree`: the
/// members the domain table places in the desktop's apps or its session.
fn session(tree: &Tree) -> BTreeSet<String> {
    domains::declared(tree)
        .0
        .into_iter()
        .filter(|member| {
            let place = &member.declaration.place;
            place.domain().name == "desktop"
                && place
                    .group()
                    .is_some_and(|group| SESSION.contains(&group.name))
        })
        .map(|member| format!("{}/", member.directory))
        .collect()
}

/// Every place in a session's code that says a person's content.
fn check(tree: &Tree) -> Vec<Finding> {
    let session = session(tree);
    let mut findings = Vec::new();
    for (path, bytes) in tree.under(PLACES) {
        let of_the_session = session.iter().any(|directory| path.starts_with(directory));
        if !of_the_session || !is_production(path) || path.ends_with("/tests.rs") {
            continue;
        }
        match judged(path, bytes) {
            Ok(found) => findings.extend(found),
            Err(unread) => findings.push(unread),
        }
    }
    findings
}

/// Where a file's tests lie: each test item's first and last place, nested
/// in a module's items and an `impl`'s functions too.
type Ranges = Vec<((usize, usize), (usize, usize))>;

/// The first and last place of `span`.
fn range(span: Span) -> ((usize, usize), (usize, usize)) {
    (
        (span.start().line, span.start().column),
        (span.end().line, span.end().column),
    )
}

/// The test items among `items`, and among the items of their modules and
/// the functions of their `impl`s.
fn tests_among(items: &[syn::Item], ranges: &mut Ranges) {
    for item in items {
        if is_tests(item) {
            ranges.push(range(item.span()));
        } else if let syn::Item::Mod(module) = item
            && let Some((_, inner)) = &module.content
        {
            tests_among(inner, ranges);
        } else if let syn::Item::Impl(block) = item {
            for function in &block.items {
                if let syn::ImplItem::Fn(function) = function
                    && syntax::is_test(&function.attrs)
                {
                    ranges.push(range(function.span()));
                }
            }
        }
    }
}

/// The findings in the file at `path`, or the finding that it is no Rust
/// the rule can read.
fn judged(path: &str, bytes: &[u8]) -> Result<Vec<Finding>, Finding> {
    let file = syntax::read(path, bytes, ID)?;
    let (_, tokens) = syntax::lexed(path, bytes, ID)?;
    let mut tests = Ranges::new();
    tests_among(&file.items, &mut tests);
    let mut found = Vec::new();
    calls(tokens, &mut found);
    Ok(found
        .into_iter()
        .filter(|(at, _)| {
            let start = (at.start().line, at.start().column);
            !tests
                .iter()
                .any(|(first, last)| *first <= start && start <= *last)
        })
        .map(|(at, by)| {
            let (line, column) = place(at);
            Finding {
                path: path.to_owned(),
                line,
                column,
                rule: ID,
                message: format!(
                    "says {} in an entry of the journal by {}: no entry holds a person's content \
                     -- say what happened, by its kind or a count, never whose or which",
                    by.what(),
                    by.how()
                ),
            }
        })
        .collect())
}

/// How a call writes a person's content.
#[derive(Debug, Clone, Copy)]
enum By {
    /// A method of [`REVEALING`]'s, with what its value is.
    Method(&'static str, &'static str),
    /// A name of [`CAPTURED`]'s that a format string captures.
    Capture(&'static str, &'static str),
    /// A name of [`CAPTURED`]'s handed to a format as an argument.
    Argument(&'static str, &'static str),
}

impl By {
    /// What the value is.
    const fn what(self) -> &'static str {
        match self {
            Self::Method(_, what) | Self::Capture(_, what) | Self::Argument(_, what) => what,
        }
    }

    /// How the call writes it, as a finding says it.
    fn how(self) -> String {
        match self {
            Self::Method(method, _) => format!("`{method}()`"),
            Self::Capture(name, _) => format!("`{{{name}}}`"),
            Self::Argument(name, _) => format!("the argument `{name}`"),
        }
    }
}

/// What a finding is made of: the place, and how the call writes.
type Found = (Span, By);

/// Every journal's writer called in `tokens`, at any depth, and what each
/// call's arguments write.
fn calls(tokens: TokenStream, found: &mut Vec<Found>) {
    let trees: Vec<TokenTree> = tokens.into_iter().collect();
    for (at, tree) in trees.iter().enumerate() {
        let TokenTree::Group(group) = tree else {
            continue;
        };
        if group.delimiter() == Delimiter::Parenthesis && is_a_writer(&trees[..at]) {
            revealed(group.stream(), found);
        } else {
            calls(group.stream(), found);
        }
    }
}

/// Whether `before`, the tokens before a parenthesis, end in a journal's
/// writer called: one of [`SAYINGS`] through `journal` (`journal::failed`);
/// a function or a method named `say` -- never its definition, `fn say`;
/// or a method `record`.
fn is_a_writer(before: &[TokenTree]) -> bool {
    let Some((TokenTree::Ident(name), rest)) = before.split_last() else {
        return false;
    };
    let through_journal = matches!(
        rest,
        [.., TokenTree::Ident(module), first, second]
            if module == "journal"
                && syntax::is_punct(Some(first), ':')
                && syntax::is_punct(Some(second), ':')
    );
    let defined = matches!(rest.last(), Some(TokenTree::Ident(word)) if word == "fn");
    let a_method = syntax::is_punct(rest.last(), '.');
    (through_journal && SAYINGS.iter().any(|saying| name == saying))
        || (name == "say" && !defined)
        || (name == "record" && a_method)
}

/// Every person's content the arguments `tokens` write, at any depth: a
/// [`REVEALING`] method called, a [`CAPTURED`] name in a format string, or
/// one handed to a format as an argument of its own.
fn revealed(tokens: TokenStream, found: &mut Vec<Found>) {
    let trees: Vec<TokenTree> = tokens.into_iter().collect();
    for (at, tree) in trees.iter().enumerate() {
        match tree {
            TokenTree::Group(group) => revealed(group.stream(), found),
            TokenTree::Ident(name) if at > 0 && syntax::is_punct(trees.get(at - 1), '.') => {
                let called = matches!(
                    trees.get(at + 1),
                    Some(TokenTree::Group(arguments))
                        if arguments.delimiter() == Delimiter::Parenthesis
                );
                if let Some((method, what)) = REVEALING.iter().find(|(method, _)| name == method)
                    && called
                {
                    found.push((name.span(), By::Method(method, what)));
                }
            }
            TokenTree::Ident(name) if handed(&trees, at) => {
                if let Some((captured, what)) = CAPTURED.iter().find(|(known, _)| name == known) {
                    found.push((name.span(), By::Argument(captured, what)));
                }
            }
            TokenTree::Literal(literal) => {
                let text = syntax::string_value(tree).unwrap_or_default();
                for (captured, what) in captures(&text) {
                    found.push((literal.span(), By::Capture(captured, what)));
                }
            }
            _ => {}
        }
    }
}

/// Whether the identifier at `at` of `trees` is an argument of its own --
/// after a comma, borrowed or not, and before a comma or the arguments'
/// end -- as a format takes the value it writes.
fn handed(trees: &[TokenTree], at: usize) -> bool {
    let mut before = at;
    if before > 0 && syntax::is_punct(trees.get(before - 1), '&') {
        before -= 1;
    }
    before > 0
        && syntax::is_punct(trees.get(before - 1), ',')
        && (at + 1 == trees.len() || syntax::is_punct(trees.get(at + 1), ','))
}

/// The [`CAPTURED`] names `text`, a format string, captures: `{name}` or
/// `{name:?}`, never an escaped `{{name}}`.
fn captures(text: &str) -> Vec<(&'static str, &'static str)> {
    let mut held = Vec::new();
    let mut rest = text;
    while let Some(open) = rest.find('{') {
        let after = &rest[open + 1..];
        if let Some(escaped) = after.strip_prefix('{') {
            rest = escaped;
            continue;
        }
        let Some(close) = after.find('}') else {
            break;
        };
        let inside = &after[..close];
        let named = inside.split(':').next().unwrap_or_default().trim();
        if let Some(known) = CAPTURED.iter().find(|(name, _)| *name == named) {
            held.push(*known);
        }
        rest = &after[close + 1..];
    }
    held
}

#[cfg(test)]
mod tests {
    use super::{RULE, WORKSPACE, captures};
    use crate::Tree;

    /// What the rule says of `tree`, each finding as its reader is told it.
    fn said(tree: &Tree) -> Vec<String> {
        (RULE.check)(tree).iter().map(ToString::to_string).collect()
    }

    /// The cases' workspace, `file` with `text` in it.
    fn workspace(file: &str, text: &str) -> Tree {
        let mut tree = Tree::new();
        for (path, manifest) in WORKSPACE {
            tree.insert(path, manifest);
        }
        tree.insert(file, text);
        tree
    }

    /// Verifies: REQ-SEC-250. Technique: partition -- a path, a title, an
    /// address in a macro's closure, a file's name of an app placed by its
    /// folder, a session service's captured name and address, a path
    /// handed to a format. Oracle: specification (§12d). Each is said where
    /// it is written, with what the call writes.
    #[test]
    fn a_person_s_content_in_a_session_s_entry_is_said_where_it_is_written() {
        let said_of = |case: usize| said(&RULE.breakers[case].tree());
        assert_eq!(
            said_of(0),
            [
                "crates/atomos-viewer/src/window.rs:2:70: says a path in an entry of the \
                 journal by `display()`: no entry holds a person's content -- say what \
                 happened, by its kind or a count, never whose or which (C-JOURNAL-2, \u{a7}12d)"
            ]
        );
        let title = said_of(1);
        assert!(
            title[0].contains(
                ":2:68: says a window's or a document's title in an entry of the journal by \
                 `title()`"
            ),
            "{title:?}"
        );
        let address = said_of(2);
        assert!(
            address[0]
                .contains(":3:63: says a file's address in an entry of the journal by `uri()`"),
            "{address:?}"
        );
        let named = said_of(3);
        assert_eq!(named.len(), 2, "{named:?}");
        let component = "crates/desktop/apps/viewer/atomos-shower/src/lib.rs";
        assert!(
            named[0].starts_with(&format!("{component}:3:15: says a file's name")),
            "{named:?}"
        );
        assert!(
            named[1].contains(":3:47: says a path's or a name's text"),
            "{named:?}"
        );
        let service = said_of(4);
        assert_eq!(service.len(), 2, "{service:?}");
        assert!(
            service[0].starts_with(
                "crates/atomos-trashd/src/service.rs:2:47: says a name in an entry of the \
                 journal by `{name}`"
            ),
            "{service:?}"
        );
        assert!(
            service[1].contains(
                ":3:50: says a file's address in an entry of the journal by \
                 `{uri}`"
            ),
            "{service:?}"
        );
        let handed = said_of(5);
        assert!(
            handed[0].contains(
                ":2:58: says a path in an entry of the journal by the argument \
                 `path`"
            ),
            "{handed:?}"
        );
    }

    /// Verifies: REQ-SEC-250. Technique: metamorphic. Oracle: invariant.
    /// The same call is a finding in a crate of the person's session and
    /// none once its crate is the machine's, or once the call moves into
    /// the file's tests.
    #[test]
    fn the_same_call_is_judged_in_the_session_s_code_alone() {
        let call = "fn f(path: &Path) {\n    journal::say(Priority::Info, &format!(\"{}\", \
                    path.display()));\n}\n";
        let app = workspace("crates/atomos-viewer/src/lib.rs", call);
        assert_eq!(said(&app).len(), 1);
        let service = workspace("crates/atomos-trashd/src/lib.rs", call);
        assert_eq!(said(&service).len(), 1);
        let machine = workspace("crates/atomos-printd/src/lib.rs", call);
        assert_eq!(said(&machine), Vec::<String>::new());
        let tested = workspace(
            "crates/atomos-viewer/src/lib.rs",
            &format!("#[cfg(test)]\nmod tests {{\n{call}}}\n"),
        );
        assert_eq!(said(&tested), Vec::<String>::new());
        let mut unplaced = Tree::new();
        unplaced.insert("crates/atomos-viewer/src/lib.rs", call);
        assert_eq!(said(&unplaced), Vec::<String>::new());
    }

    /// Verifies: REQ-SEC-250. Technique: equivalence partitioning -- a
    /// capture plain and with a format spec, an escaped brace, a name the
    /// rule does not know, an unclosed brace. Oracle: the format string's
    /// grammar (`std::fmt`).
    #[test]
    fn a_format_string_captures_what_its_braces_name() {
        let names = |text| {
            captures(text)
                .into_iter()
                .map(|(name, _)| name)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            names("{path} and {uri:?} and {title:>8}"),
            ["path", "uri", "title"]
        );
        assert_eq!(names("{{name}} {peer} {} {0}"), Vec::<&str>::new());
        assert_eq!(names("{name:>8} {name"), ["name"]);
    }

    /// Verifies: REQ-SEC-250. Technique: error guessing -- a session's file
    /// the lexer refuses. Oracle: specification (a rule fails closed).
    #[test]
    fn a_session_s_file_it_cannot_read_is_a_finding() {
        let found = said(&workspace(
            "crates/atomos-viewer/src/lib.rs",
            "fn f() { journal::say(\"\n",
        ));
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].starts_with("crates/atomos-viewer/src/lib.rs:0:0: is no Rust"),
            "{found:?}"
        );
    }
}
