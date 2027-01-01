// SPDX-License-Identifier: Apache-2.0

//! R6.5 of the desktop's rulebook: the gtk-rs macros are an allow-list.
//!
//! gtk-rs's macros expand to `unsafe` blocks that a crate's
//! `#![forbid(unsafe_code)]` lets through, coming from another crate
//! (desktop-quality US-16). That is sound only for macros someone looked
//! at, so the macros atomos writes are those `ci/gtk-macros.tsv` names,
//! each on a row with its reason: a new one is a decision. Every Rust file
//! under `crates/` and `fuzz/targets/` is held to the list, as its tokens
//! -- comments and literals are no macro, and a macro's body is read like
//! any code:
//!
//! - a function-like macro by its path, `glib::clone!`, `gtk::...!`;
//! - an attribute macro, `#[glib::object_subclass]`;
//! - a derive, `#[derive(glib::Properties, gtk::CompositeTemplate)]`;
//! - and a `use` of one of the crates that imports a listed macro, or
//!   `clone`, `closure` or `closure_local`, under a bare name, which would
//!   hide it from the reading above.
//!
//! The crates are glib, gtk, gio, gdk, gsk, adw and sourceview5. A helper
//! attribute an allowed macro reads (`#[template_child]`, `#[property]`,
//! `#[weak]`) is that macro's, and not counted.
//!
//! It ports `ci/gtk-macros.py`, which read the text with regular
//! expressions over it with its comments and strings blanked: the paths it
//! matched are matched segment by segment alike. It differs where the text
//! is not the code: a path written with spaces, `glib :: g_message !`, is
//! read; a path in a block comment, or after a character literal `'"'`
//! that the Python took for a string's start, is not; the comparison
//! `glib::x!= y` is no macro; a segment that is no crate's but ends in
//! one's name, `myglib::Foo` in a derive, is no crate's path; an
//! attribute's name is read whole, where the Python took its lower-case
//! prefix (`#[glib::derivedProperties]` was `derived`); and a list or a
//! source the Python could not decode, which it crashed on and the stage
//! passed, is a finding -- as are a source that does not lex, a symbolic
//! link among the sources, which the compiler may follow to a file or a
//! directory of them, and a tree with no Rust of the crates to read.

use std::collections::BTreeSet;

use atomos_tsv::{Fields, Form, Refused};

use crate::flat::{Delimiter, Group, Ident, Spacing, Span, Stream, Token};
use crate::syntax::{is_punct, is_rust, lexed, place};
use crate::unsafety::{attribute, is_separator, links, streams, unread};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "R6.5";

/// The allow-list, from the repository's root.
const LIST: &str = "ci/gtk-macros.tsv";

/// The allow-list's form: each row a macro's name, as written after its
/// crate's path, and why it is allowed.
const MACROS: Form<2> = Form::new(["name", "why"]);

/// Where the Rust files held to the list are: all of the repository's.
const SOURCES: &[&str] = crate::RUST_SOURCES;

/// What the rule reads: the sources and the list.
const PLACES: &[&str] = &["crates/", "fuzz/targets/", LIST];

/// The gtk-rs crates whose macros are held to the list.
const CRATES: &[&str] = &["glib", "gtk", "gio", "gdk", "gsk", "adw", "sourceview5"];

/// The macros an import may not name, listed or not: gtk-rs's closures,
/// which read as functions when imported.
const CLOSURES: &[&str] = &["clone", "closure", "closure_local"];

/// The tree the breakers and passers name the list of: the four macros the
/// Python's own cases allowed.
const FOUR: (&str, &str) = (
    LIST,
    "# The cases' list.\n# kind: data\n# columns:\tname\twhy\n\
     clone\tglib::clone!\nobject_subclass\t#[glib::object_subclass]\n\
     Properties\t#[derive(glib::Properties)]\nCompositeTemplate\t#[derive(gtk::CompositeTemplate)]\n",
);

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "only the gtk-rs macros ci/gtk-macros.tsv allows are written, each by its path",
    verifies: &[],
    // A security invariant (measurement 0182): no `unsafe` of a macro's
    // expansion nobody looked at.
    class: Class::Security,
    set: Set::Unsafe,
    reach: Reach::File {
        kinds: &["rs"],
        context: &[LIST],
    },
    places: PLACES,
    reads: Reads::Tokens,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a macro nobody allowed",
            files: &[
                FOUR,
                ("crates/atomos-a/src/case.rs", "glib::g_message!(\"x\");"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/case.rs",
                line: 1,
                says: "uses the gtk-rs macro g_message, which ci/gtk-macros.tsv does not allow",
            }]),
        },
        Breaker {
            name: "a derive nobody allowed",
            files: &[
                FOUR,
                (
                    "crates/atomos-a/src/case.rs",
                    "#[derive(Default, glib::SharedBoxed)]\nstruct S;",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/case.rs",
                line: 1,
                says: "uses the gtk-rs macro SharedBoxed, which ci/gtk-macros.tsv does not allow",
            }]),
        },
        Breaker {
            name: "an attribute nobody allowed",
            files: &[
                FOUR,
                (
                    "crates/atomos-a/src/case.rs",
                    "#[glib::async_test]\nfn f() {}",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/case.rs",
                line: 1,
                says: "uses the gtk-rs macro async_test, which ci/gtk-macros.tsv does not allow",
            }]),
        },
        Breaker {
            name: "a bare import",
            files: &[
                FOUR,
                (
                    "crates/atomos-a/src/case.rs",
                    "use glib::clone;\nclone!(move || ());",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/case.rs",
                line: 1,
                says: "imports the gtk-rs macro clone under a bare name",
            }]),
        },
        Breaker {
            name: "a type is no macro",
            files: &[
                FOUR,
                (
                    "crates/atomos-a/src/case.rs",
                    "use glib::{Object, Properties};\nlet o: glib::Object;",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/case.rs",
                line: 1,
                says: "imports the gtk-rs macro Properties under a bare name",
            }]),
        },
        Breaker {
            name: "a macro nobody allowed in a fuzz target, in another macro's body",
            files: &[
                FOUR,
                ("crates/atomos-a/src/lib.rs", "fn f() {}"),
                (
                    "fuzz/targets/read.rs",
                    "fuzz_target!(|d: &[u8]| { gtk::glib::g_print!(\"x\"); });",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/targets/read.rs",
                line: 1,
                says: "uses the gtk-rs macro g_print, which ci/gtk-macros.tsv does not allow",
            }]),
        },
        Breaker {
            name: "no list",
            files: &[("crates/atomos-a/src/case.rs", "fn f() {}")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/gtk-macros.tsv",
                line: 0,
                says: "is no file of the tree, and every gtk-rs macro is held to it",
            }]),
        },
        Breaker {
            name: "a list whose header declares other columns",
            files: &[
                (
                    LIST,
                    "# kind: data\n# columns:\tmacro\twhy\nclone\tglib::clone!\n",
                ),
                ("crates/atomos-a/src/case.rs", "fn f() {}"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/gtk-macros.tsv",
                line: 0,
                says: "declares the columns `macro why`, where its reader reads `name why`",
            }]),
        },
        Breaker {
            name: "no Rust file of the crates to read",
            files: &[FOUR, ("fuzz/targets/read.rs", "fn main() {}")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/",
                line: 0,
                says: "holds no Rust file to read",
            }]),
        },
        Breaker {
            name: "a row without a reason, and a row without a name",
            files: &[
                (
                    LIST,
                    "# kind: data\n# columns:\tname\twhy\nclone\n\tglib::clone!\n",
                ),
                ("crates/atomos-a/src/lib.rs", "fn f() {}"),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "ci/gtk-macros.tsv",
                    line: 3,
                    says: "names no macro or gives no reason",
                },
                Expected {
                    path: "ci/gtk-macros.tsv",
                    line: 4,
                    says: "names no macro or gives no reason",
                },
            ]),
        },
        Breaker {
            name: "a Rust file that does not lex",
            files: &[FOUR, ("crates/atomos-a/src/case.rs", "fn f() { \"open }")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/case.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
        Breaker {
            name: "a symbolic link to a Rust file, to a directory of them, and to any file",
            files: &[FOUR, ("crates/atomos-a/src/lib.rs", "fn f() {}")],
            links: &[
                "crates/atomos-a/src/linked.rs",
                "crates/atomos-a/src/sys",
                "crates/atomos-a/src/data.txt",
            ],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/src/data.txt",
                    line: 0,
                    says: "is a symbolic link",
                },
                Expected {
                    path: "crates/atomos-a/src/linked.rs",
                    line: 0,
                    says: "is a symbolic link",
                },
                Expected {
                    path: "crates/atomos-a/src/sys",
                    line: 0,
                    says: "is a symbolic link",
                },
            ]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "allowed macros",
            files: &[
                FOUR,
                (
                    "crates/atomos-a/src/case.rs",
                    "let c = glib::clone!(#[weak] w, move || ());\n#[glib::object_subclass]\n\
                     #[derive(Debug, glib::Properties, gtk::CompositeTemplate)]\nstruct S;",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a comment and a string",
            files: &[
                FOUR,
                (
                    "crates/atomos-a/src/case.rs",
                    "// glib::g_message!\nlet s = \"gtk::foo!\";\n/* gtk::bar! */",
                ),
            ],
            links: &[],
        },
        Case {
            name: "imports of what no macro is, and macros of other crates",
            files: &[
                FOUR,
                (
                    "crates/atomos-a/src/case.rs",
                    "use gtk::{gio, glib};\nuse glib::prelude::*;\nuse gtk::glib::clone::Downgrade;\n\
                     use std::clone;\nformat!(\"x\");\n#[serde::rename]\n#[derive(serde::Serialize)]\n\
                     struct S;",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a macro outside the places read or in no Rust file",
            files: &[
                FOUR,
                ("examples/a.rs", "glib::g_message!(\"x\");"),
                ("crates/atomos-a/data/plan.txt", "glib::g_message!(\"x\");"),
                ("crates/atomos-a/src/lib.rs", "fn f() {}"),
            ],
            links: &[],
        },
    ]),
};

/// Whether `name` is a lower-case name, as a module's or a function's is:
/// `[a-z_][a-z0-9_]*`.
fn is_lower(name: &str) -> bool {
    let mut characters = name.chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_lowercase() || first == '_')
        && characters.all(|rest| rest.is_ascii_lowercase() || rest.is_ascii_digit() || rest == '_')
}

/// Whether `segment` is one of [`CRATES`].
fn is_crate(segment: &Ident<'_>) -> bool {
    CRATES.iter().any(|name| segment == name)
}

/// The path that starts at `at` of `stream`, an identifier: its segments,
/// and where the tokens after it start.
fn path<'a>(stream: &[Token<'a>], at: usize) -> (Vec<Ident<'a>>, usize) {
    let mut segments = Vec::new();
    let mut end = at;
    while let Some(Token::Ident(segment)) = stream.get(end) {
        segments.push(*segment);
        end += 1;
        if !is_separator(stream, end) || !matches!(stream.get(end + 2), Some(Token::Ident(_))) {
            break;
        }
        end += 2;
    }
    (segments, end)
}

/// Whether a `!` that invokes a macro starts at `at` of `stream`: not the
/// `!=` of a comparison.
pub(crate) fn is_invoked(stream: &[Token<'_>], at: usize) -> bool {
    matches!(
        stream.get(at),
        Some(Token::Punct(bang)) if bang.as_char() == '!'
            && !(bang.spacing() == Spacing::Joint && is_punct(stream.get(at + 1), '='))
    )
}

/// The macro a function-like invocation of the path `segments` is, as the
/// Python matched it: a crate's segment, then lower-case ones to the last,
/// the macro's name; with the segment of the crate.
fn invoked<'a>(segments: &[Ident<'a>]) -> Option<(Ident<'a>, Ident<'a>)> {
    let (&name, before) = segments.split_last()?;
    if !is_lower(name.as_str()) {
        return None;
    }
    let lower = before
        .iter()
        .rposition(|segment| !is_lower(segment.as_str()))
        .map_or(0, |upper| upper + 1);
    let crate_segment = before[lower..].iter().find(|segment| is_crate(segment))?;
    Some((*crate_segment, name))
}

/// The macro an attribute of the path `segments` is, as the Python
/// matched it: the crate's segment first, then the first segment that is
/// not a lower-case one before another -- or, where that does not start
/// lower-case, the one before it.
fn attributed<'a>(segments: &[Ident<'a>]) -> Option<Ident<'a>> {
    let (first, rest) = segments.split_first()?;
    if !is_crate(first) {
        return None;
    }
    let last = rest.len().checked_sub(1)?;
    let at = rest[..last]
        .iter()
        .position(|segment| !is_lower(segment.as_str()))
        .unwrap_or(last);
    if rest[at]
        .as_str()
        .starts_with(|first: char| first.is_ascii_lowercase() || first == '_')
    {
        return Some(rest[at]);
    }
    at.checked_sub(1).map(|before| rest[before])
}

/// The macros a derive of the path `segments` names, as the Python
/// matched them: after each crate's segment, the first segment that is not
/// a lower-case one before another.
fn derived_names<'a>(segments: &[Ident<'a>]) -> Vec<Ident<'a>> {
    let mut names = Vec::new();
    let mut from = 0;
    let last = segments.len().saturating_sub(1);
    while let Some(crate_segment) = (from..last).find(|&at| is_crate(&segments[at])) {
        let name = (crate_segment + 1..last)
            .find(|&at| !is_lower(segments[at].as_str()))
            .unwrap_or(last);
        names.push(segments[name]);
        from = name + 1;
    }
    names
}

/// The names a `use` that starts at `at` of `stream` imports from one of
/// the crates, as the Python read them: every identifier after the leading
/// lower-case segments, to the `;`.
fn imported<'a>(stream: &[Token<'a>], at: usize) -> Vec<Ident<'a>> {
    let Some(Token::Ident(first)) = stream.get(at + 1) else {
        return Vec::new();
    };
    if !is_crate(first) || !is_separator(stream, at + 2) {
        return Vec::new();
    }
    let mut rest = at + 4;
    while let Some(Token::Ident(segment)) = stream.get(rest)
        && is_lower(segment.as_str())
        && is_separator(stream, rest + 1)
    {
        rest += 3;
    }
    let mut names = Vec::new();
    for token in stream[rest.min(stream.len())..]
        .iter()
        .take_while(|token| !is_punct(Some(token), ';'))
    {
        match token {
            Token::Ident(name) => names.push(*name),
            Token::Group(group) => names.extend(
                streams(group.stream())
                    .into_iter()
                    .flatten()
                    .filter_map(|token| match token {
                        Token::Ident(name) => Some(name),
                        _ => None,
                    }),
            ),
            _ => {}
        }
    }
    names
}

/// A gtk-rs macro some tokens name.
#[derive(Debug)]
struct Named<'a> {
    /// Where the finding about it is: the import's `use`, the attribute's
    /// `#`, or the crate's segment of an invocation's path.
    span: Span,
    /// The macro's name, as written after the crate's path.
    name: Ident<'a>,
    /// Whether an import names it under a bare name.
    imported: bool,
}

/// The macros a derive's `list` names.
fn derive_list<'a>(list: &Group<'a>) -> Vec<Ident<'a>> {
    let list: Vec<Token<'a>> = list.stream().into_iter().collect();
    let mut names = Vec::new();
    let mut from = 0;
    while from < list.len() {
        let (segments, end) = path(&list, from);
        names.extend(derived_names(&segments));
        from = end.max(from + 1);
    }
    names
}

/// The gtk-rs macros the tokens at `at` of `stream` name, and where the
/// tokens to read after them start.
fn named<'a>(stream: &[Token<'a>], at: usize) -> (Vec<Named<'a>>, usize) {
    let each_at = |names: Vec<Ident<'a>>, span: Span, imported: bool| -> Vec<Named<'a>> {
        names
            .into_iter()
            .map(|name| Named {
                span,
                name,
                imported,
            })
            .collect()
    };
    match &stream[at] {
        Token::Ident(word) if word == "use" => {
            (each_at(imported(stream, at), word.span(), true), at + 1)
        }
        Token::Ident(_) => {
            let (segments, end) = path(stream, at);
            let names = if is_invoked(stream, end) {
                invoked(&segments)
                    .map(|(crate_segment, name)| Named {
                        span: crate_segment.span(),
                        name,
                        imported: false,
                    })
                    .into_iter()
                    .collect()
            } else {
                Vec::new()
            };
            (names, end)
        }
        token => {
            let names = match attribute(stream, at) {
                Some((false, body)) => match body.as_slice() {
                    [Token::Ident(derive), Token::Group(list), ..]
                        if derive == "derive" && list.delimiter() == Delimiter::Parenthesis =>
                    {
                        derive_list(list)
                    }
                    _ => attributed(&path(&body, 0).0).into_iter().collect(),
                },
                _ => Vec::new(),
            };
            (each_at(names, token.span(), false), at + 1)
        }
    }
}

/// Every gtk-rs macro `tokens` use that `allowed` does not hold, and every
/// import of one under a bare name: each place, and what is wrong there.
fn used(tokens: Stream<'_>, allowed: &BTreeSet<&str>) -> Vec<((usize, usize), String)> {
    let mut found = Vec::new();
    for stream in streams(tokens) {
        let mut at = 0;
        while at < stream.len() {
            let (names, next) = named(&stream, at);
            for Named {
                span,
                name,
                imported,
            } in names
            {
                let name = name.as_str();
                let listed = allowed.contains(name);
                if imported && (listed || CLOSURES.contains(&name)) {
                    found.push((
                        place(span),
                        format!(
                            "imports the gtk-rs macro {name} under a bare name; write it by its \
                             path, so that the allow-list sees it"
                        ),
                    ));
                } else if !imported && !listed {
                    found.push((
                        place(span),
                        format!(
                            "uses the gtk-rs macro {name}, which ci/gtk-macros.tsv does not \
                             allow; a new macro is a decision, written there with its reason"
                        ),
                    ));
                }
            }
            at = next;
        }
    }
    found
}

/// The macros the list allows, and a finding for each row it cannot read;
/// or the finding that there is no list to read.
fn listed(tree: &Tree) -> Result<(BTreeSet<&str>, Vec<Finding>), Finding> {
    let whole = |message: String| Finding {
        path: LIST.to_owned(),
        line: 0,
        column: 0,
        rule: ID,
        message,
    };
    let bytes = tree.file(LIST).ok_or_else(|| {
        whole(
            "is no file of the tree, and every gtk-rs macro is held to it: restore the allow-list"
                .to_owned(),
        )
    })?;
    let text = std::str::from_utf8(bytes)
        .map_err(|why| whole(format!("is no text the rule can read ({why})")))?;
    MACROS
        .declared(text)
        .map_err(|undeclared| whole(atomos_error::said(&undeclared)))?;
    let mut allowed = BTreeSet::new();
    let mut findings = Vec::new();
    for row in MACROS.rows(text) {
        match row {
            Ok(Fields {
                values: [name, _why],
                ..
            }) => {
                allowed.insert(name);
            }
            Err(Refused { line, .. }) => findings.push(Finding {
                line,
                ..whole("names no macro or gives no reason".to_owned())
            }),
        }
    }
    Ok((allowed, findings))
}

/// Every place in `tree` that breaks the rule.
fn check(tree: &Tree) -> Vec<Finding> {
    let (allowed, mut findings) = match listed(tree) {
        Ok(listed) => listed,
        Err(absent) => return vec![absent],
    };
    findings.extend(links(tree, SOURCES, ID));
    findings.extend(unread(tree, ID));
    for (path, bytes) in tree.under(SOURCES) {
        if !is_rust(path) {
            continue;
        }
        match lexed(path, bytes, ID) {
            Err(unread) => findings.push(unread),
            Ok((_, tokens)) => {
                findings.extend(used(tokens.stream(), &allowed).into_iter().map(
                    |((line, column), message)| Finding {
                        path: path.to_owned(),
                        line,
                        column,
                        rule: ID,
                        message,
                    },
                ));
            }
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::*;

    use super::{FOUR, LIST, RULE, check, used};
    use crate::Tree;
    use crate::syntax::lexed;

    /// The macros the Python's own cases allowed.
    const ALLOWED: &[&str] = &[
        "clone",
        "object_subclass",
        "Properties",
        "CompositeTemplate",
    ];

    /// What the rule says of `source` against [`ALLOWED`], shortly: each
    /// finding's line, and `uses <name>` or `imports <name>`.
    fn said(source: &str) -> Vec<String> {
        let (_, tokens) = lexed("a.rs", source.as_bytes(), "R6.5").expect("Rust");
        let allowed: BTreeSet<&str> = ALLOWED.iter().copied().collect();
        let mut said: Vec<String> = used(tokens.stream(), &allowed)
            .into_iter()
            .map(|((line, _), message)| {
                let mut words = message.split(' ');
                let verb = words.next().unwrap_or_default();
                let name = words.nth(3).unwrap_or_default().trim_end_matches(',');
                format!("{line} {verb} {name}")
            })
            .collect();
        said.sort();
        said
    }

    /// Each finding of `files`: its path, line and message.
    fn found(files: &[(&str, &[u8])]) -> Vec<(String, usize, String)> {
        let mut tree = Tree::new();
        for (path, bytes) in files {
            tree.insert(*path, *bytes);
        }
        let mut found: Vec<_> = check(&tree)
            .into_iter()
            .map(|finding| (finding.path, finding.line, finding.message))
            .collect();
        found.sort();
        found
    }

    // The Python's own cases (FIXED), each with the count of findings it
    // asked for; oracle: ci/gtk-macros.py's answers.
    #[test]
    fn the_python_s_fixed_cases_are_answered_as_it_answered_them() {
        let fixed: &[(&str, &[&str])] = &[
            (
                "let c = glib::clone!(#[weak] w, move || ());\n#[glib::object_subclass]\n\
                 #[derive(Debug, glib::Properties, gtk::CompositeTemplate)]\nstruct S;",
                &[],
            ),
            ("glib::g_message!(\"x\");", &["1 uses g_message"]),
            (
                "#[derive(Default, glib::SharedBoxed)]\nstruct S;",
                &["1 uses SharedBoxed"],
            ),
            ("#[glib::async_test]\nfn f() {}", &["1 uses async_test"]),
            (
                "use glib::clone;\nclone!(move || ());",
                &["1 imports clone"],
            ),
            ("// glib::g_message!\nlet s = \"gtk::foo!\";", &[]),
            (
                "use glib::{Object, Properties};\nlet o: glib::Object;",
                &["1 imports Properties"],
            ),
        ];
        for (source, expected) in fixed {
            assert_eq!(said(source), *expected, "{source}");
        }
    }

    /// A finding, shortly: its path, line, column and message.
    type Place = (&'static str, usize, usize, String);

    /// Each breaker's name, and the findings it is found for.
    fn breakers() -> Vec<(&'static str, Vec<Place>)> {
        let case = "crates/atomos-a/src/case.rs";
        let uses = |name: &str| {
            format!(
                "uses the gtk-rs macro {name}, which ci/gtk-macros.tsv does not allow; a new \
                 macro is a decision, written there with its reason"
            )
        };
        let imports = |name: &str| {
            format!(
                "imports the gtk-rs macro {name} under a bare name; write it by its path, so \
                 that the allow-list sees it"
            )
        };
        let listed = |message: &str| vec![(LIST, 0, 0, message.to_owned())];
        vec![
            (
                "a macro nobody allowed",
                vec![(case, 1, 1, uses("g_message"))],
            ),
            (
                "a derive nobody allowed",
                vec![(case, 1, 1, uses("SharedBoxed"))],
            ),
            (
                "an attribute nobody allowed",
                vec![(case, 1, 1, uses("async_test"))],
            ),
            ("a bare import", vec![(case, 1, 1, imports("clone"))]),
            (
                "a type is no macro",
                vec![(case, 1, 1, imports("Properties"))],
            ),
            (
                "a macro nobody allowed in a fuzz target, in another macro's body",
                vec![("fuzz/targets/read.rs", 1, 27, uses("g_print"))],
            ),
            (
                "no list",
                listed(
                    "is no file of the tree, and every gtk-rs macro is held to it: restore the \
                     allow-list",
                ),
            ),
            (
                "a list whose header declares other columns",
                listed("declares the columns `macro why`, where its reader reads `name why`"),
            ),
            (
                "no Rust file of the crates to read",
                vec![(
                    "crates/",
                    0,
                    0,
                    "holds no Rust file to read: nothing to read is no pass".to_owned(),
                )],
            ),
            (
                "a row without a reason, and a row without a name",
                vec![
                    (LIST, 3, 0, "names no macro or gives no reason".to_owned()),
                    (LIST, 4, 0, "names no macro or gives no reason".to_owned()),
                ],
            ),
            (
                "a Rust file that does not lex",
                vec![(
                    case,
                    0,
                    0,
                    "is no Rust the rule can read (line 1, column 10: cannot parse string into \
                     token stream; the compiler refuses it too)"
                        .to_owned(),
                )],
            ),
            (
                "a symbolic link to a Rust file, to a directory of them, and to any file",
                [
                    "crates/atomos-a/src/data.txt",
                    "crates/atomos-a/src/linked.rs",
                    "crates/atomos-a/src/sys",
                ]
                .into_iter()
                .map(|path| {
                    (
                        path,
                        0,
                        0,
                        "is a symbolic link, which the compiler follows and the rule does not: \
                         what it points at would be compiled unread; write the file itself"
                            .to_owned(),
                    )
                })
                .collect(),
            ),
        ]
    }

    // Partition by the kind of finding, each breaker's; oracle: R6.5 and
    // the Python's wording.
    #[test]
    fn each_breaker_is_found_for_what_it_breaks_where_it_breaks_it() {
        let expected = breakers();
        assert_eq!(expected.len(), RULE.breakers.all().len());
        for (name, findings) in &expected {
            let breaker = RULE
                .breakers
                .all()
                .iter()
                .find(|breaker| breaker.name == *name)
                .expect("a breaker of the name");
            let mut found: Vec<_> = check(&breaker.tree())
                .into_iter()
                .map(|finding| (finding.path, finding.line, finding.column, finding.message))
                .collect();
            found.sort();
            let findings: Vec<_> = findings
                .iter()
                .map(|(path, line, column, message)| {
                    ((*path).to_owned(), *line, *column, message.clone())
                })
                .collect();
            assert_eq!(found, findings, "{name}");
        }
    }

    // Partition of the paths, attributes, derives and imports the Python
    // read, each answered as ci/gtk-macros.py answered it (run on each
    // input, 2026-12-22); oracle: the Python.
    #[test]
    fn every_form_of_macro_is_read_as_the_python_read_it() {
        let cases: &[(&str, &[&str])] = &[
            ("gtk::glib::clone!(x);", &[]),
            ("relm4::gtk::foo!();", &["1 uses foo"]),
            ("glib::Foo::bar!();", &[]),
            ("glib::foo::Bar!();", &[]),
            ("self::glib::x!();", &["1 uses x"]),
            ("Foo::glib::Foo::gtk::y!();", &["1 uses y"]),
            ("glib::x != y;", &[]),
            ("myglib::foo!();", &[]),
            ("gtk4::foo!();", &[]),
            ("#[glib::object_subclass]", &[]),
            (
                "#[gtk::template_callbacks(functions)]",
                &["1 uses template_callbacks"],
            ),
            ("#[glib::Foo]", &[]),
            ("#[glib::foo::Bar]", &["1 uses foo"]),
            ("#![glib::foo]", &[]),
            ("#[::glib::foo]", &[]),
            ("#[ glib::foo ]", &["1 uses foo"]),
            ("#[glib]", &[]),
            ("#[derive(glib::Foo::Bar)]", &["1 uses Foo"]),
            ("#[derive(glib::subclass::Foo)]", &["1 uses Foo"]),
            ("#[derive(gtk::glib::Boxed)]", &["1 uses Boxed"]),
            (
                "#[derive(glib::Foo::gtk::Bar)]",
                &["1 uses Bar", "1 uses Foo"],
            ),
            ("#[derive(Debug,\nglib::Enum)]", &["1 uses Enum"]),
            ("#[derive]", &[]),
            ("#[derive(, ::glib::Enum)]", &["1 uses Enum"]),
            ("use glib::clone;", &["1 imports clone"]),
            ("use gtk::glib::{self, clone};", &["1 imports clone"]),
            (
                "use glib::closure_local as c;",
                &["1 imports closure_local"],
            ),
            ("use glib::clone::Downgrade;", &[]),
            ("use ::glib::clone;", &[]),
            ("use std::clone;", &[]),
            ("use glib::subclass::prelude::*;", &[]),
            ("use gtk::{glib::clone, prelude::*};", &["1 imports clone"]),
            (
                "pub(crate) use glib::{Object, Properties};",
                &["1 imports Properties"],
            ),
            ("use glib::Object as clone;", &["1 imports clone"]),
            ("use glib", &[]),
            ("use glib::", &[]),
            (
                "\n\n  use glib::{closure,\n  Object};",
                &["3 imports closure"],
            ),
        ];
        for (source, expected) in cases {
            assert_eq!(said(source), *expected, "{source}");
        }
    }

    // Each deliberate difference from the Python, which matched the text
    // with its strings and line comments blanked: the input that shows it,
    // and the answer of the tokens, which is the compiler's.
    #[test]
    fn the_differences_from_the_text_reading_python_are_the_code_s_answers() {
        // Spaces inside a path are the same path to the compiler; the
        // Python found none of these.
        assert_eq!(said("glib :: g_message !();"), ["1 uses g_message"]);
        assert_eq!(said("# [glib::foo]"), ["1 uses foo"]);
        // A block comment is no code; the Python blanked only `//`.
        assert_eq!(said("/* glib::g_message!() */"), [] as [&str; 0]);
        // A character literal of a quote is no string's start; the Python
        // blanked from it to the next quote, the macro between them too.
        assert_eq!(
            said("let q = '\"';\nglib::g_message!();\nlet s = \"x\";"),
            ["2 uses g_message"]
        );
        // `x!=` is a comparison, which the Python read as a macro.
        assert_eq!(said("glib::x!= y;"), [] as [&str; 0]);
        // A segment that ends in a crate's name is no crate's; the
        // Python's derive pattern had no word boundary.
        assert_eq!(said("#[derive(myglib::Foo)]"), [] as [&str; 0]);
        // An attribute's name is read whole; the Python took its
        // lower-case prefix, `derived`.
        assert_eq!(
            said("#[glib::derivedProperties]"),
            ["1 uses derivedProperties"]
        );
        // A list or a source the Python could not decode crashed it, and
        // the stage, reading no finding, passed.
        let source: &[u8] = b"fn f() {}";
        assert_eq!(
            found(&[(LIST, &[0xff]), ("crates/atomos-a/src/lib.rs", source)]),
            [(
                LIST.to_owned(),
                0,
                "is no text the rule can read (invalid utf-8 sequence of 1 bytes from index 0)"
                    .to_owned()
            )]
        );
        assert_eq!(
            found(&[
                (FOUR.0, FOUR.1.as_bytes()),
                ("crates/atomos-a/src/lib.rs", &[0xff])
            ])
            .len(),
            1
        );
    }

    // Boundary values of the list's rows; oracle: the Python's reading --
    // a blank row or a `#` row skipped, a row a name, a tab and a reason.
    #[test]
    fn the_list_s_rows_are_read_as_the_python_read_them() {
        let source: &[u8] = b"use glib::wrapper;\nglib::wrapper!();";
        let list = "# kind: data\n# columns:\tname\twhy\n# a comment\n\n   \n\
                    wrapper\tthe public type\r\n#no\tskipped\n  \t  \n\
                    \tno name\nno reason\t  \nno tab\n";
        let row = |line: usize| {
            (
                LIST.to_owned(),
                line,
                "names no macro or gives no reason".to_owned(),
            )
        };
        // `wrapper` is listed: its use passes, and its import is found.
        assert_eq!(
            found(&[
                (LIST, list.as_bytes()),
                ("crates/atomos-a/src/lib.rs", source)
            ]),
            [
                (
                    "ci/gtk-macros.tsv".to_owned(),
                    9,
                    "names no macro or gives no reason".to_owned()
                ),
                row(10),
                row(11),
                (
                    "crates/atomos-a/src/lib.rs".to_owned(),
                    1,
                    "imports the gtk-rs macro wrapper under a bare name; write it by its path, so \
                     that the allow-list sees it"
                        .to_owned()
                ),
            ]
        );
    }

    /// The Python's expressions, as the oracle of the property below.
    struct Python {
        function: regex::Regex,
        attribute: regex::Regex,
        derive: regex::Regex,
        derived: regex::Regex,
        import: regex::Regex,
        name: regex::Regex,
    }

    impl Python {
        fn new() -> Self {
            let crates = "(?:glib|gtk|gio|gdk|gsk|adw|sourceview5)";
            let compiled = |pattern: String| regex::Regex::new(&pattern).expect("the Python's");
            Self {
                function: compiled(format!(
                    r"\b{crates}::(?:[a-z_][a-z0-9_]*::)*([a-z_][a-z0-9_]*)!"
                )),
                attribute: compiled(format!(
                    r"#\[\s*{crates}::(?:[a-z_][a-z0-9_]*::)*([a-z_][a-z0-9_]*)"
                )),
                derive: compiled(r"#\[\s*derive\s*\(([^)]*)\)".to_owned()),
                derived: compiled(format!(
                    r"{crates}::(?:[a-z_][a-z0-9_]*::)*([A-Za-z_][A-Za-z0-9_]*)"
                )),
                import: compiled(format!(
                    r"\buse\s+{crates}::(?:[a-z_][a-z0-9_]*::)*\{{?([^;]*)"
                )),
                name: compiled(r"[A-Za-z_][A-Za-z0-9_]*".to_owned()),
            }
        }

        /// What the Python's `used` and `held` said of `code`, a text
        /// without strings or comments, shortly as [`said`] says it.
        fn said(&self, code: &str) -> Vec<String> {
            let line = |at: usize| code[..at].matches('\n').count() + 1;
            let mut said = Vec::new();
            let mut written = |at: usize, name: &str| {
                if !ALLOWED.contains(&name) {
                    said.push(format!("{} uses {name}", line(at)));
                }
            };
            for pattern in [&self.function, &self.attribute] {
                for found in pattern.captures_iter(code) {
                    written(found.get(0).expect("whole").start(), &found[1]);
                }
            }
            for found in self.derive.captures_iter(code) {
                let at = found.get(0).expect("whole").start();
                for item in self.derived.captures_iter(&found[1]) {
                    written(at, &item[1]);
                }
            }
            for found in self.import.captures_iter(code) {
                let at = found.get(0).expect("whole").start();
                for name in self.name.find_iter(&found[1]) {
                    let name = name.as_str();
                    if ALLOWED.contains(&name)
                        || ["clone", "closure", "closure_local"].contains(&name)
                    {
                        said.push(format!("{} imports {name}", line(at)));
                    }
                }
            }
            said.sort();
            said
        }
    }

    /// The segments the property's paths are made of: the crates, other
    /// crates' and modules' names, and the names of macros and types --
    /// none a mixed-case name that starts lower-case, whose prefix the
    /// Python took, or a name that ends in a crate's.
    const SEGMENTS: &[&str] = &[
        "glib",
        "gtk",
        "adw",
        "sourceview5",
        "std",
        "self",
        "clone",
        "closure",
        "object_subclass",
        "g_message",
        "x1",
        "_private",
        "Properties",
        "Object",
        "Foo",
        "CompositeTemplate",
    ];

    /// A path of `picks` of [`SEGMENTS`].
    fn joined(picks: &[usize]) -> String {
        picks
            .iter()
            .map(|pick| SEGMENTS[*pick])
            .collect::<Vec<_>>()
            .join("::")
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        // Differential against the Python's own expressions, over paths
        // of every form the rule reads -- invoked, an attribute, derived,
        // imported plain and in a group -- on lines after any number of
        // blank ones.
        #[test]
        fn every_path_is_read_as_the_python_s_expressions_read_it(
            first in proptest::collection::vec(0..SEGMENTS.len(), 1..5),
            second in proptest::collection::vec(0..SEGMENTS.len(), 1..5),
            blank in 0usize..3,
            form in 0usize..5,
        ) {
            let (one, two) = (joined(&first), joined(&second));
            let code = match form {
                0 => format!("{one}!();"),
                1 => format!("#[{one}]\nstruct S;"),
                2 => format!("#[derive(Debug, {one}, {two})]\nstruct S;"),
                3 => format!("use {one};"),
                _ => format!("use {one}::{{{two}, {one}}};"),
            };
            let code = format!("{}{code}", "\n".repeat(blank));
            prop_assert_eq!(said(&code), Python::new().said(&code), "{}", code);
        }
    }
}
