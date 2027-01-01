// SPDX-License-Identifier: Apache-2.0

//! §5d rule 17: a parser is `read`.
//!
//! A parser is `read(input) -> Result<T, Error>`, and a conversion that can
//! fail only by "not one of these" is `FromStr` (rule 17, §7). So a
//! function named `parse` or `from_text` visible beyond its module -- any
//! visibility but the private one -- in a crate's code outside its tests
//! is a finding; and a fuzz target `read_*`, named for the parser it
//! feeds, that calls no function or method named `read` is one too. Each
//! may be on `ci/parser-names.tsv` by its path, with why the name stays and
//! what would end the exception; a row that excepts nothing any more is a
//! finding, so that the list only shrinks.
//!
//! A crate's code is a file under its `src/`, read by `syn`: a test module,
//! a test function, an `impl` for the tests and a file whose first
//! attribute is `#![cfg(test)]` are not read, nor are comments and
//! literals. A function written out in a macro's tokens -- a
//! `macro_rules!` body's, an invocation's -- is code of the crate as much
//! as one outside: its tokens are read for a visibility, the function's
//! qualifiers, `fn` and the name, where no item is parsed and so no
//! attribute is read. A trait's method, `syn::parse::Parse::parse`
//! among them, has no visibility of its own and is the trait's name; and a
//! foreign function's declaration, in an `extern` block, is no parser of
//! the crate's: its name is the foreign library's symbol and its signature
//! the C one, never the `read` the rule asks for -- the function the crate
//! writes around it is the parser the rule reads. A fuzz target is judged
//! whatever its attributes: it is a program the fuzzer builds, never a
//! test, and a `#![cfg(test)]` on it is no exception. A target's call is
//! read in its code and in its macros' tokens -- `fuzz!(|data| read(data))`
//! -- as a name followed by its arguments, which a function's own `fn read`
//! is not.
//!
//! It ports the shell's `check_parser_names`, which matched one line of
//! text at a time. It finds what that could not: a parser written over two
//! lines, an `async`, `unsafe` or `extern` one, and a call `read::<T>(..)`
//! with its type written. It passes what it read wrongly: a parser in a
//! test function or test `impl` outside a test module, a `read(` in a
//! string, a target that defines `fn read` and never calls it, and a
//! foreign declaration named `parse`. A function a macro assembles from
//! its variables, `$vis fn $name`, is no function until it is expanded,
//! and is read by neither; the queued widening of this rule (fuzzreads)
//! reads every public `read`. The list absent, which the script read as no
//! exception at all, is a finding (D8), as is a source the rule cannot
//! parse.

use std::collections::BTreeSet;

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use syn::visit::{self, Visit};

use super::Exceptions;
use crate::syntax::{self, is_punct_of, is_rust, is_test};
use crate::unsafety::{streams_of, unread};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-NAMES-2";

/// The parsers not named `read`, each with why.
const LIST: Exceptions = Exceptions {
    path: "ci/parser-names.tsv",
    reason: "why the name stays and what would end the exception",
    unused: "names no parser otherwise now",
};

/// The names no parser has.
const REFUSED: [&str; 2] = ["parse", "from_text"];

/// The words a function's qualifiers are written with, between its
/// visibility and its `fn`; an `extern`'s ABI is a literal.
const QUALIFIERS: [&str; 5] = ["const", "async", "safe", "unsafe", "extern"];

/// The beginning of a fuzz target's path that feeds a parser.
const TARGETS: &str = "fuzz/targets/read_";

/// What the rule reads: the crates, the fuzz targets and the list.
const PLACES: &[&str] = &["crates/", "fuzz/targets/", LIST.path];

/// The list of the breakers and passers: one target excepted.
const LISTED: (&str, &str) = (
    LIST.path,
    "# The cases' list.\nfuzz/targets/read_image.rs\tread through a Read + Seek\n",
);

/// The excepted target, which reads through a function of another name.
const IMAGE: (&str, &str) = (
    "fuzz/targets/read_image.rs",
    "fn main() { let _ = atomos_image::from_reader(&[][..]); }",
);

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "no function named parse or from_text is visible beyond its module, and every fuzz \
            target read_* calls a read, but those ci/parser-names.tsv names",
    verifies: &["REQ-CI-43"],
    // Mixed in measurement 0182: the naming positive, the refused names a
    // rule. Its construction is one `Read` trait whose every implementer
    // has a fuzz target (0182's row for module_names and parser_names),
    // and its positive form the queued lane fuzzreads' widening: every
    // public read fed by a target. Ported as it is.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::File {
        kinds: &["rs"],
        context: &[LIST.path],
    },
    places: PLACES,
    reads: Reads::Rust,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a parse visible beyond its module",
            files: &[
                LISTED,
                IMAGE,
                ("crates/atomos-a/src/lib.rs", "pub fn parse(text: &str) {}"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 1,
                says: "names a parser parse",
            }]),
        },
        Breaker {
            name: "a from_text visible to its crate, in an impl, over two lines",
            files: &[
                LISTED,
                IMAGE,
                (
                    "crates/atomos-a/src/units.rs",
                    "impl Size {\n    pub(crate) const fn\n    from_text(text: &str) {}\n}",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/units.rs",
                line: 3,
                says: "names a parser from_text",
            }]),
        },
        Breaker {
            name: "an async parse, which the script's pattern missed",
            files: &[
                LISTED,
                IMAGE,
                (
                    "crates/atomos-a/src/lib.rs",
                    "mod inner { pub async fn parse() {} }",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 1,
                says: "names a parser parse",
            }]),
        },
        Breaker {
            name: "a parse written out in a macro_rules! body, which the script found",
            files: &[
                LISTED,
                IMAGE,
                (
                    "crates/atomos-a/src/lib.rs",
                    "macro_rules! m { () => { pub fn parse(t: &str) {} }; }",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 1,
                says: "names a parser parse",
            }]),
        },
        Breaker {
            name: "a read_ target that calls no read, behind a #![cfg(test)]",
            files: &[
                LISTED,
                IMAGE,
                ("crates/atomos-a/src/lib.rs", "pub fn read() {}"),
                ("fuzz/targets/read_x.rs", "#![cfg(test)]\nfn main() {}"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/targets/read_x.rs",
                line: 0,
                says: "calls no function named read",
            }]),
        },
        Breaker {
            name: "a read_ target that calls no read",
            files: &[
                LISTED,
                IMAGE,
                ("crates/atomos-a/src/lib.rs", "pub fn read() {}"),
                (
                    "fuzz/targets/read_dns.rs",
                    "fn main() { afl::fuzz!(|data| { let _ = dns::decode(data); }); }",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/targets/read_dns.rs",
                line: 0,
                says: "calls no function named read",
            }]),
        },
        Breaker {
            name: "a read_ target that defines read and says it in a string, which the script \
                   took for a call",
            files: &[
                LISTED,
                IMAGE,
                ("crates/atomos-a/src/lib.rs", "pub fn read() {}"),
                (
                    "fuzz/targets/read_dns.rs",
                    "fn read(data: &[u8]) {}\nfn main() { afl::fuzz!(|data| { decode(data); \
                     \"read(\"; }); }",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/targets/read_dns.rs",
                line: 0,
                says: "calls no function named read",
            }]),
        },
        Breaker {
            name: "a read_ target whose tests alone call read",
            files: &[
                LISTED,
                IMAGE,
                ("crates/atomos-a/src/lib.rs", "pub fn read() {}"),
                (
                    "fuzz/targets/read_dns.rs",
                    "fn main() { decode(&[]); }\nmod inner { fn f() { (g)(1); } }\n\
                     #[cfg(test)]\nmod tests { fn t() { let _ = dns::read(&[]); } }",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/targets/read_dns.rs",
                line: 0,
                says: "calls no function named read",
            }]),
        },
        Breaker {
            name: "a listed target that calls read",
            files: &[
                LISTED,
                (
                    "fuzz/targets/read_image.rs",
                    "fn main() { atomos_image::read(&[]); }",
                ),
                ("crates/atomos-a/src/lib.rs", "pub fn read() {}"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/parser-names.tsv",
                line: 2,
                says: "lists fuzz/targets/read_image.rs, which names no parser otherwise now: take the row out, the list only shrinks",
            }]),
        },
        Breaker {
            name: "a row without its reason",
            files: &[
                (LIST.path, "fuzz/targets/read_image.rs\n"),
                IMAGE,
                ("crates/atomos-a/src/lib.rs", "pub fn read() {}"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/parser-names.tsv",
                line: 1,
                says: "lists fuzz/targets/read_image.rs without all of its columns: write what it excepts, a tab, then why the name stays and what would end the exception",
            }]),
        },
        Breaker {
            name: "no list",
            files: &[IMAGE, ("crates/atomos-a/src/lib.rs", "pub fn read() {}")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/parser-names.tsv",
                line: 0,
                says: "is no file of the tree, and the rule reads its exceptions there: restore the list -- its header alone, where nothing is excepted",
            }]),
        },
        Breaker {
            name: "no Rust file of the crates to read",
            files: &[LISTED, IMAGE],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/",
                line: 0,
                says: "holds no Rust file to read",
            }]),
        },
        Breaker {
            name: "a source that does not parse",
            files: &[LISTED, IMAGE, ("crates/atomos-a/src/lib.rs", "pub fn (")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "parsers named read, the trait's parse, and parse in the tests and in comments",
        files: &[
            (
                LIST.path,
                "# The cases' list.\nfuzz/targets/read_image.rs\tread through a Read + Seek\n\
                 crates/atomos-jinja/src/parser.rs\tthe compiler's, until slice 15\n",
            ),
            IMAGE,
            (
                "crates/atomos-jinja/src/parser.rs",
                "pub fn parse(text: &str) {}",
            ),
            (
                "crates/atomos-a/src/lib.rs",
                "pub fn read(text: &str) {}\nfn parse() {}\nimpl syn::parse::Parse for S {\n    \
                 fn parse(input: ParseStream) {}\n}\ntrait T { fn parse(); }\n\
                 // pub fn parse(text: &str)\nconst A: &str = \"pub fn parse(\";\n\
                 #[cfg(test)]\nmod tests {\n    pub fn parse() {}\n}\n\
                 #[test]\npub fn from_text() {}\n#[cfg(test)]\nimpl S { pub fn parse() {} }\n\
                 impl S { #[cfg(test)] pub fn parse() {} }\n\
                 macro_rules! m { ($v:vis) => { $v fn parse() {} fn from_text() {} }; }\n\
                 fn f() { m!(pub fn parsed() {}); m!(extern \"C\" { pub fn parse(); }); }\n\
                 extern \"C\" { pub fn parse(); }\n",
            ),
            (
                "crates/atomos-a/src/support.rs",
                "#![cfg(test)]\npub fn parse() {}\n",
            ),
            ("crates/atomos-a/tests/case.rs", "pub fn parse() {}\n"),
            (
                "fuzz/targets/read_config.rs",
                "fn main() { let _ = atomos_config::read(\"\"); }",
            ),
            (
                "fuzz/targets/read_head.rs",
                "fn main() { let _ = Head::read::<u8>(&[]); }",
            ),
            (
                "fuzz/targets/read_bytes.rs",
                "fn main() { let _ = (&[][..]).read(&mut []); }",
            ),
            (
                "fuzz/targets/read_dns.rs",
                "fn main() { afl::fuzz!(|data| { let _ = dns::read(data); }); }",
            ),
            ("fuzz/targets/check_x.rs", "fn main() {}"),
            ("fuzz/targets/read_notes.txt", "nothing"),
        ],
        links: &[],
    }]),
};

/// The functions named as parsers in a crate's code outside its tests:
/// each name, at its place.
#[derive(Debug, Default)]
struct Parsers {
    /// Each name, its line and column.
    found: Vec<(String, (usize, usize))>,
}

impl Parsers {
    /// `signature` found, where it is visible beyond its module and named
    /// as a parser.
    fn judge(&mut self, visibility: &syn::Visibility, signature: &syn::Signature) {
        let name = signature.ident.to_string();
        if !matches!(visibility, syn::Visibility::Inherited) && REFUSED.contains(&name.as_str()) {
            self.found
                .push((name, syntax::place(signature.ident.span())));
        }
    }
}

impl<'ast> Visit<'ast> for Parsers {
    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        if !is_test(&module.attrs) {
            visit::visit_item_mod(self, module);
        }
    }

    fn visit_item_impl(&mut self, block: &'ast syn::ItemImpl) {
        if !is_test(&block.attrs) {
            visit::visit_item_impl(self, block);
        }
    }

    fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
        if !is_test(&function.attrs) {
            self.judge(&function.vis, &function.sig);
            visit::visit_item_fn(self, function);
        }
    }

    fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
        if !is_test(&function.attrs) {
            self.judge(&function.vis, &function.sig);
            visit::visit_impl_item_fn(self, function);
        }
    }

    fn visit_macro(&mut self, invocation: &'ast syn::Macro) {
        self.found.extend(written_in(invocation.tokens.clone()));
    }
}

/// Whether the tokens `before` a name end in a visibility beyond the
/// module, the function's qualifiers and `fn`: `pub` or `pub(..)`, then
/// any of [`QUALIFIERS`] and an ABI's literal.
fn is_visible_function(before: &[TokenTree]) -> bool {
    let [qualified @ .., TokenTree::Ident(keyword)] = before else {
        return false;
    };
    if keyword != "fn" {
        return false;
    }
    let mut rest = qualified;
    while let [earlier @ .., qualifier] = rest
        && match qualifier {
            TokenTree::Literal(_) => true,
            TokenTree::Ident(word) => QUALIFIERS.iter().any(|qualifier| word == qualifier),
            _ => false,
        }
    {
        rest = earlier;
    }
    match rest {
        [.., TokenTree::Ident(word)] => word == "pub",
        [.., TokenTree::Ident(word), TokenTree::Group(scope)] => {
            word == "pub" && scope.delimiter() == Delimiter::Parenthesis
        }
        _ => false,
    }
}

/// Whether `group`, after the tokens `before` it, is a foreign block's
/// braces: `extern { .. }`, or `extern "C" { .. }`.
fn is_foreign_block(group: &proc_macro2::Group, before: &[TokenTree]) -> bool {
    let after_extern = match before {
        [.., TokenTree::Ident(word), TokenTree::Literal(_)] | [.., TokenTree::Ident(word)] => {
            word == "extern"
        }
        _ => false,
    };
    after_extern && group.delimiter() == Delimiter::Brace
}

/// Every function named as a parser that `tokens`, a macro's, write out
/// visible beyond its module ([`is_visible_function`]), outside a foreign
/// block: its name, its line and column. Read without recursing, each
/// token once.
fn written_in(tokens: TokenStream) -> Vec<(String, (usize, usize))> {
    let mut found = Vec::new();
    let mut open = vec![tokens];
    while let Some(stream) = open.pop() {
        let tokens: Vec<TokenTree> = stream.into_iter().collect();
        for (at, token) in tokens.iter().enumerate() {
            match token {
                TokenTree::Group(group) if !is_foreign_block(group, &tokens[..at]) => {
                    open.push(group.stream());
                }
                TokenTree::Ident(name)
                    if REFUSED.iter().any(|refused| name == refused)
                        && is_visible_function(&tokens[..at]) =>
                {
                    found.push((name.to_string(), syntax::place(name.span())));
                }
                _ => {}
            }
        }
    }
    found
}

/// Whether `tokens`, a macro's -- syn's -- call `read`: the name followed
/// by its arguments, not after `fn`.
fn calls_in(tokens: TokenStream) -> bool {
    streams_of(tokens).iter().any(|stream| {
        stream.iter().enumerate().any(|(at, token)| {
            let before = at.checked_sub(1).and_then(|before| stream.get(before));
            matches!(token, TokenTree::Ident(name) if name == "read")
                && matches!(
                    stream.get(at + 1),
                    Some(TokenTree::Group(arguments)) if arguments.delimiter() == Delimiter::Parenthesis
                )
                && !matches!(before, Some(TokenTree::Ident(word)) if word == "fn")
                && !is_punct_of(before, '\'')
        })
    })
}

/// Whether a fuzz target's code outside its tests calls `read`.
#[derive(Debug, Default)]
struct Calls {
    /// Whether it does.
    read: bool,
}

impl<'ast> Visit<'ast> for Calls {
    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        if !is_test(&module.attrs) {
            visit::visit_item_mod(self, module);
        }
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(function) = &*call.func {
            self.read |= function
                .path
                .segments
                .last()
                .is_some_and(|last| last.ident == "read");
        }
        visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        self.read |= call.method == "read";
        visit::visit_expr_method_call(self, call);
    }

    fn visit_macro(&mut self, invocation: &'ast syn::Macro) {
        self.read |= calls_in(invocation.tokens.clone());
    }
}

/// A name the rule refuses, unless the list excepts its file.
#[derive(Debug)]
struct Named<'a> {
    /// The file, from the repository's root.
    path: &'a str,
    /// The parser's name and its line and column; none for a read_ target
    /// that calls no read.
    parser: Option<(String, (usize, usize))>,
}

/// Every parser of `tree` named `parse` or `from_text` and every read_
/// target that calls no read; and a finding for each file the rule cannot
/// parse.
fn named(tree: &Tree) -> (Vec<Named<'_>>, Vec<Finding>) {
    let mut named = Vec::new();
    let mut unparsed = Vec::new();
    for (path, bytes) in tree.under(&["crates/", "fuzz/targets/"]) {
        let source = syntax::within_crate(path).starts_with("src/");
        if !is_rust(path) || !(source || path.starts_with(TARGETS)) {
            continue;
        }
        let file = match syntax::read(path, bytes, ID) {
            Ok(file) => file,
            Err(unread) => {
                unparsed.push(unread);
                continue;
            }
        };
        if source && is_test(&file.attrs) {
            continue;
        }
        if source {
            let mut parsers = Parsers::default();
            parsers.visit_file(&file);
            named.extend(parsers.found.into_iter().map(|parser| Named {
                path,
                parser: Some(parser),
            }));
        } else {
            let mut calls = Calls::default();
            calls.visit_file(&file);
            if !calls.read {
                named.push(Named { path, parser: None });
            }
        }
    }
    (named, unparsed)
}

/// Every place in `tree` that breaks the rule.
fn check(tree: &Tree) -> Vec<Finding> {
    let (rows, mut findings) = match LIST.rows(tree, ID) {
        Ok(listed) => listed,
        Err(absent) => return vec![absent],
    };
    findings.extend(unread(tree, ID));
    let (named, unparsed) = named(tree);
    findings.extend(unparsed);
    let mut excepted = BTreeSet::new();
    for Named { path, parser } in named {
        if let Some(row) = rows.iter().find(|row| row.entry == path) {
            excepted.insert(row.entry.as_str());
            continue;
        }
        let path = path.to_owned();
        findings.push(match parser {
            Some((name, (line, column))) => Finding {
                path,
                line,
                column,
                rule: ID,
                message: format!(
                    "names a parser {name}: call it read, returning Result<T, Error>; a \
                     conversion that fails only by not being one of its kind is FromStr"
                ),
            },
            None => Finding {
                path,
                line: 0,
                column: 0,
                rule: ID,
                message: "is a read_ fuzz target that calls no function named read: feed it the \
                          format's read, or name the target for what it does; one that reads \
                          its format through more than one function goes on \
                          ci/parser-names.tsv with why"
                    .to_owned(),
            },
        });
    }
    findings.extend(
        rows.iter()
            .filter(|row| tree.judges(&row.entry) && !excepted.contains(row.entry.as_str()))
            .map(|row| LIST.unused(row, ID)),
    );
    findings
}

#[cfg(test)]
mod tests {
    use super::{RULE, calls_in, written_in};

    /// The findings of `files`: each path, line and the message's first
    /// words.
    fn found(files: &[(&str, &str)]) -> Vec<(String, usize, String)> {
        let mut tree = crate::Tree::new();
        for (path, text) in files {
            tree.insert(*path, text.as_bytes());
        }
        let mut found: Vec<(String, usize, String)> = (RULE.check)(&tree)
            .into_iter()
            .map(|finding| {
                let head: Vec<&str> = finding.message.split(' ').take(4).collect();
                (finding.path, finding.line, head.join(" "))
            })
            .collect();
        found.sort();
        found
    }

    /// Verifies: REQ-CI-43. Technique: partition. Oracle: specification.
    /// A macro's tokens call read where the name is followed by its
    /// arguments, and not where it is defined, a lifetime, a path's middle
    /// or no call.
    #[test]
    fn a_macro_calls_read_where_the_name_takes_arguments() {
        let calls = |text: &str| calls_in(text.parse().expect("tokens"));
        assert!(calls("read(data)"));
        assert!(calls("{ let _ = x::read (data); }"));
        assert!(calls("|data| decoder.read(data)"));
        assert!(!calls("fn read(data: &[u8]) {}"));
        assert!(!calls("'read (x)"));
        assert!(!calls("read::Reader::new(data)"));
        assert!(!calls("read [0]"));
        assert!(!calls("\"read(\""));
        assert!(!calls("reader(data)"));
    }

    /// Verifies: REQ-CI-43. Technique: partition. Oracle: specification.
    /// Each kind of finding at its place: a parser at its name's line, a
    /// target, a listed file that is excepted once for each of its
    /// parsers, and a row that excepts nothing.
    #[test]
    fn each_finding_is_at_its_place_and_an_excepted_file_is_excepted_whole() {
        let found = found(&[
            (
                "ci/parser-names.tsv",
                "crates/atomos-a/src/listed.rs\tuntil slice 15\nfuzz/targets/read_gone.rs\tgone\n",
            ),
            (
                "crates/atomos-a/src/listed.rs",
                "pub fn parse() {}\npub fn from_text() {}\n",
            ),
            (
                "crates/atomos-a/src/lib.rs",
                "fn f() {}\n\npub fn parse() {}\n",
            ),
            ("fuzz/targets/read_x.rs", "fn main() {}"),
        ]);
        assert_eq!(
            found,
            [
                (
                    "ci/parser-names.tsv".to_owned(),
                    2,
                    "lists fuzz/targets/read_gone.rs, which names".to_owned()
                ),
                (
                    "crates/atomos-a/src/lib.rs".to_owned(),
                    3,
                    "names a parser parse:".to_owned()
                ),
                (
                    "fuzz/targets/read_x.rs".to_owned(),
                    0,
                    "is a read_ fuzz".to_owned()
                ),
            ]
        );
    }

    /// Verifies: REQ-CI-43. Technique: partition. Oracle: specification.
    /// A macro's tokens write a parser where a visibility beyond the module,
    /// the function's qualifiers and `fn` come before its name, at any
    /// depth; not a private one, another item, another visibility's
    /// brackets, a word between, or a foreign block's declaration.
    #[test]
    fn a_macro_writes_a_parser_where_a_visible_fn_names_it() {
        let written = |text: &str| -> Vec<(String, (usize, usize))> {
            written_in(text.parse().expect("tokens"))
        };
        assert_eq!(
            written("pub fn parse(t: &str) {}"),
            [("parse".to_owned(), (1, 8))]
        );
        assert_eq!(
            written("{ () => { pub(crate) const unsafe extern \"C\" fn from_text() {} } }"),
            [("from_text".to_owned(), (1, 49))]
        );
        assert_eq!(
            written("extern (pub fn parse)"),
            [("parse".to_owned(), (1, 16))]
        );
        for other in [
            "parse",
            "fn parse() {}",
            "pub struct parse;",
            "x.parse()",
            "pub [crate] fn parse() {}",
            "pub x fn parse() {}",
            "extern \"C\" { pub fn parse(); }",
            "unsafe extern { pub fn from_text(); }",
        ] {
            assert_eq!(written(other), [], "{other}");
        }
    }

    /// Verifies: REQ-CI-43. Technique: partition. Oracle: specification.
    /// A fuzz target behind `#![cfg(test)]` is judged as any target, where
    /// a crate's source behind it is a test's and is not read.
    #[test]
    fn a_fuzz_target_is_judged_whatever_its_attributes() {
        assert_eq!(
            found(&[
                ("ci/parser-names.tsv", "# The list.\n"),
                (
                    "crates/atomos-a/src/lib.rs",
                    "#![cfg(test)]\npub fn parse() {}\n"
                ),
                ("fuzz/targets/read_x.rs", "#![cfg(test)]\nfn main() {}"),
            ]),
            [(
                "fuzz/targets/read_x.rs".to_owned(),
                0,
                "is a read_ fuzz".to_owned()
            )]
        );
    }
}
