// SPDX-License-Identifier: Apache-2.0

//! A Rust file read as the compiler reads it, and what every rule that
//! reads Rust asks of it: where a place is, and whether code is a test's.

use proc_macro2::{Span, TokenStream, TokenTree};

use crate::{Finding, Tree};

/// The deepest the groups of a file a rule reads nest: `(`, `[` and `{`.
pub const DEEPEST: usize = 64;

/// The most tokens a rule reads in a row within one group, between two of
/// its separators -- `,` and `;` -- or its ends, or between the items and
/// statements a `{..}` group ends: one followed by an attribute's `#` or by
/// a word no expression goes on with -- any but `else`, `as` and a `for`
/// loop's `in`. After such a group the parser is back at the group's items,
/// statements or arms, which it reads in a loop, so the items of a file
/// each start a run anew; an `else if` chain, a cast before an assignment's
/// `=` and a struct's pattern before `in` recurse on, and run on.
pub const LONGEST: usize = 512;

/// The stack a check runs on. syn's parser recurses about a frame for each
/// group a token is nested in and for each prefix before it -- a `!`, a
/// `&`, a path's segment -- so a file's depth is bounded by [`DEEPEST`]
/// times [`LONGEST`], and this holds that bound in an unoptimised build;
/// only the pages used are the machine's.
pub const STACK: usize = 512 << 20;

/// The file at `path`, read as its tokens -- its comments and the insides
/// of its literals gone, the bodies of its macros kept -- with its text; or
/// the finding that it is no Rust a rule can read, which the compiler
/// refuses too, so that a rule fails closed rather than pass what it could
/// not read. A byte-order mark is the lexer's to pass over, as the
/// compiler's does, so that every token's byte offset is one in the text.
pub(crate) fn lexed<'a>(
    path: &str,
    bytes: &'a [u8],
    rule: &'static str,
) -> Result<(&'a str, TokenStream), Finding> {
    let unread = |why: String| Finding {
        path: path.to_owned(),
        line: 0,
        column: 0,
        rule,
        message: format!("is no Rust the rule can read ({why}; the compiler refuses it too)"),
    };
    let text = std::str::from_utf8(bytes).map_err(|why| unread(why.to_string()))?;
    let tokens = text.parse().map_err(|why: proc_macro2::LexError| {
        let (line, column) = place(why.span());
        unread(format!("line {line}, column {column}: {why}"))
    })?;
    Ok((text, tokens))
}

/// Whether the file at `path` has the extension `extension`, as written:
/// the index's paths are matched as Git's pathspecs match them, by case.
pub(crate) fn has_extension(path: &str, extension: &str) -> bool {
    std::path::Path::new(path)
        .extension()
        .is_some_and(|found| found == extension)
}

/// Whether `path` is a Rust file's: its extension is `rs`.
pub(crate) fn is_rust(path: &str) -> bool {
    has_extension(path, "rs")
}

/// Whether `token` is the punctuation `character`.
pub(crate) fn is_punct(token: Option<&TokenTree>, character: char) -> bool {
    matches!(token, Some(TokenTree::Punct(punct)) if punct.as_char() == character)
}

/// Every file of `tree` under `places` that `reads` takes as Rust, read,
/// in the order of their paths: each a syntax tree, or a finding of `rule`
/// in `found` where it is no Rust the rule can read ([`read`]).
pub(crate) fn parsed<'t>(
    tree: &'t Tree,
    places: &'t [&'t str],
    reads: fn(&Tree, &str) -> bool,
    rule: &'static str,
    found: &mut Vec<Finding>,
) -> Vec<(&'t str, syn::File)> {
    tree.under(places)
        .filter(|(path, _)| reads(tree, path))
        .filter_map(|(path, bytes)| match read(path, bytes, rule) {
            Ok(file) => Some((path, file)),
            Err(unread) => {
                found.push(unread);
                None
            }
        })
        .collect()
}

/// The file at `path`, read: its syntax tree, or the finding that it is no
/// Rust a rule can read -- which the compiler refuses too, or which nests
/// past what a rule reads -- so a rule fails closed rather than pass what
/// it could not read.
pub(crate) fn read(path: &str, bytes: &[u8], rule: &'static str) -> Result<syn::File, Finding> {
    let unread = |why: String| Finding {
        path: path.to_owned(),
        line: 0,
        column: 0,
        rule,
        message: format!("is no Rust the rule can read ({why})"),
    };
    let text = std::str::from_utf8(bytes).map_err(|why| unread(why.to_string()))?;
    let refused = |why: String| unread(format!("{why}; the compiler refuses it too"));
    // The tokens first, which proc-macro2 reads without recursing: how
    // deep the file goes is known before syn's parser, which recurses, is
    // given it.
    let tokens: proc_macro2::TokenStream = text
        .strip_prefix('\u{feff}')
        .unwrap_or(text)
        .parse()
        .map_err(|why: proc_macro2::LexError| {
            let (line, column) = place(why.span());
            refused(format!("line {line}, column {column}: {why}"))
        })?;
    if let Some(past) = past_the_bounds(tokens) {
        return Err(unread(past.said()));
    }
    syn::parse_file(text).map_err(|why| {
        let start = why.span().start();
        refused(format!(
            "line {}, column {}: {why}",
            start.line,
            start.column + 1
        ))
    })
}

/// Where a file's tokens first go past what a rule reads, and which bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Past {
    /// Its line, from one.
    line: usize,
    /// Its column, from one.
    column: usize,
    /// Whether groups nest too deep there, rather than run too long.
    deep: bool,
}

impl Past {
    /// Where, and which bound, as the finding says it.
    fn said(self) -> String {
        let Self { line, column, deep } = self;
        if deep {
            format!("line {line}, column {column}: groups nested more than {DEEPEST} deep")
        } else {
            format!(
                "line {line}, column {column}: more than {LONGEST} tokens in a row with no `,` or `;`"
            )
        }
    }
}

/// Where `tokens` first nest deeper than [`DEEPEST`] or run longer than
/// [`LONGEST`]; none where they never do.
fn past_the_bounds(tokens: proc_macro2::TokenStream) -> Option<Past> {
    // Each open group: its tokens still to read, how many in a row, and
    // whether the last was a `{..}` group.
    let mut open: Vec<(proc_macro2::token_stream::IntoIter, usize, bool)> =
        vec![(tokens.into_iter(), 0, false)];
    while let Some((tokens, run, braced)) = open.last_mut() {
        let Some(token) = tokens.next() else {
            open.pop();
            continue;
        };
        if *braced && starts_anew(&token) {
            *run = 0;
        }
        *braced = matches!(&token, proc_macro2::TokenTree::Group(group) if group.delimiter() == proc_macro2::Delimiter::Brace);
        *run += 1;
        let (line, column) = place(token.span());
        if *run > LONGEST {
            return Some(Past {
                line,
                column,
                deep: false,
            });
        }
        match token {
            proc_macro2::TokenTree::Punct(punct) if matches!(punct.as_char(), ',' | ';') => {
                *run = 0;
            }
            proc_macro2::TokenTree::Group(group) => {
                if open.len() >= DEEPEST {
                    return Some(Past {
                        line,
                        column,
                        deep: true,
                    });
                }
                open.push((group.stream().into_iter(), 0, false));
            }
            _ => {}
        }
    }
    None
}

/// Whether `token`, after a `{..}` group, starts an item, a statement or
/// an arm anew ([`LONGEST`]): an attribute's `#`, or a word but `else`,
/// `as` and `in`.
fn starts_anew(token: &proc_macro2::TokenTree) -> bool {
    match token {
        proc_macro2::TokenTree::Ident(word) => {
            !["else", "as", "in"].iter().any(|going_on| word == going_on)
        }
        proc_macro2::TokenTree::Punct(punct) => punct.as_char() == '#',
        _ => false,
    }
}

/// The line and column, from one, where `span` starts.
pub(crate) fn place(span: Span) -> (usize, usize) {
    let start = span.start();
    (start.line, start.column + 1)
}

/// Whether `attributes` make what they are on a test's: `#[test]`, or
/// `#[cfg(test)]` -- `test` anywhere in a `cfg`'s predicate but under a
/// `not`, which `cfg(not(test))` is the code outside the tests.
pub(crate) fn is_test(attributes: &[syn::Attribute]) -> bool {
    attributes.iter().any(|attribute| {
        if attribute.path().is_ident("test") {
            return true;
        }
        attribute.path().is_ident("cfg")
            && attribute
                .parse_args::<syn::Meta>()
                .is_ok_and(|predicate| implied(&predicate).0 == Some(true))
    })
}

/// What a `cfg` predicate says of `test`: where it is true, and where it is
/// false -- `Some(true)` where that holds only in a test build, `Some(false)`
/// only outside one, `None` in both: `any(unix, test)` is code of the
/// product on unix, and `not(any(unix, not(test)))` code of tests alone.
fn implied(predicate: &syn::Meta) -> (Option<bool>, Option<bool>) {
    let syn::Meta::List(list) = predicate else {
        return if predicate.path().is_ident("test") && matches!(predicate, syn::Meta::Path(_)) {
            (Some(true), Some(false))
        } else {
            (None, None)
        };
    };
    let inner: Vec<(Option<bool>, Option<bool>)> = list
        .parse_args_with(syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated)
        .map_or_else(
            |_| Vec::new(),
            |nested| nested.iter().map(implied).collect(),
        );
    // Each of `all` is true where it is: one that says something says it;
    // it is false where one is, which says only what each says alike.
    let one = |said: Vec<Option<bool>>| said.into_iter().flatten().next();
    let alike = |said: Vec<Option<bool>>| {
        let first = *said.first()?;
        said.iter()
            .all(|each| *each == first)
            .then_some(first)
            .flatten()
    };
    let (true_, false_): (Vec<_>, Vec<_>) = inner.iter().copied().unzip();
    if list.path.is_ident("not") {
        return match inner.as_slice() {
            [(when_true, when_false)] => (*when_false, *when_true),
            _ => (None, None),
        };
    }
    if list.path.is_ident("all") {
        return (one(true_), alike(false_));
    }
    if list.path.is_ident("any") {
        return (alike(true_), one(false_));
    }
    (None, None)
}

/// Whether `path` is a crate's code outside its tests: a Rust file under
/// its `src/`, or its build script. Only the crate's own `tests/`,
/// `benches/` and `examples/` -- beside `src/`, as Cargo finds its test
/// targets -- hold the tests: a module under `src/tests/` is the crate's
/// code like any other, compiled into it, whatever its directory is named.
pub(crate) fn is_production(path: &str) -> bool {
    let within = within_crate(path);
    std::path::Path::new(path)
        .extension()
        .is_some_and(|extension| extension == "rs")
        && (within.starts_with("src/") || within == "build.rs")
}

/// `path` from its crate's root: what follows `crates/<name>/`, or the
/// whole path where it is no workspace crate's.
pub(crate) fn within_crate(path: &str) -> &str {
    path.strip_prefix("crates/")
        .and_then(|rest| rest.split_once('/'))
        .map_or(path, |(_, within)| within)
}

#[cfg(test)]
mod tests {
    use super::{DEEPEST, LONGEST, is_production, is_test, read};
    use crate::{Set, Tree, check, of};

    fn attributes(source: &str) -> Vec<syn::Attribute> {
        syn::parse_str::<syn::ItemFn>(&format!("{source} fn f() {{}}"))
            .expect("a function")
            .attrs
    }

    #[test]
    fn code_is_known_as_a_test_s_by_its_attributes_but_under_a_not() {
        for test in [
            "#[test]",
            "#[cfg(test)]",
            "#[cfg(all(test, unix))]",
            "#[cfg(any(test, all(test, unix)))]",
            "#[cfg(not(not(test)))]",
            "#[cfg(all(unix, not(not(test))))]",
            "#[cfg(not(any(unix, not(test))))]",
            "#[cfg(not(any(not(test))))]",
        ] {
            assert!(is_test(&attributes(test)), "{test}");
        }
        for code in [
            "",
            "#[inline]",
            "#[cfg(unix)]",
            "#[cfg(not(test))]",
            "#[cfg(all(unix, not(test)))]",
            "#[cfg(any(unix, test))]",
            "#[cfg(any(test, not(test)))]",
            "#[cfg(not(any(unix, test)))]",
            "#[cfg(not(all(unix, test)))]",
            "#[cfg(not(unix))]",
            "#[cfg(not())]",
            "#[cfg(any())]",
            "#[cfg(doc)]",
            "#[cfg(target_os(linux))]",
            "#[cfg(any(\"test\"))]",
            "#[cfg(feature = \"test\")]",
            "#[cfg()]",
        ] {
            assert!(!is_test(&attributes(code)), "{code}");
        }
    }

    /// A function whose body nests `depth` groups, each after `prefix`
    /// `!`s, around one name.
    fn nested(depth: usize, prefix: usize) -> String {
        let open = format!("{}(", "!".repeat(prefix));
        format!(
            "fn f() -> bool {{ {}x{} }}\n",
            open.repeat(depth),
            ")".repeat(depth)
        )
    }

    #[test]
    fn a_file_at_every_bound_is_read_on_the_check_s_stack_and_past_one_is_refused() {
        // The file, the function's body and its parameters' group are
        // three; the rest are the body's parentheses, each after the most
        // `!`s a run holds but the group and the name.
        let deepest = nested(DEEPEST - 2, LONGEST - 1);
        let mut tree = Tree::new();
        tree.insert("crates/atomos-ci/src/deep.rs", deepest.as_bytes());
        // The gtk-rs macros' list, which R6.5 finds absent otherwise, and
        // the registry of generated files, which C-GENERATED-1 does.
        tree.insert("ci/gtk-macros.tsv", "clone\tglib::clone!\n");
        tree.insert(
            "ci/generated.tsv",
            "# kind: data\n# columns:\tpath\tgenerator\tinputs\twhy\n",
        );
        // The rules that read Rust: the docs rules would find their own
        // places absent, and the records' rule, which reads no Rust, says
        // only that the records are not in a tree of one file.
        assert_eq!(
            check(&[of(Set::Lint), of(Set::Unsafe)].concat(), &tree)
                .into_iter()
                .filter(|finding| finding.rule != "\u{a7}8 records")
                .collect::<Vec<_>>(),
            [],
            "read, and nothing found in it"
        );
        let finding = read("a.rs", nested(DEEPEST - 1, 1).as_bytes(), "\u{a7}0")
            .err()
            .expect("too deep");
        assert!(
            finding
                .message
                .contains(&format!("groups nested more than {DEEPEST} deep")),
            "{}",
            finding.message
        );
        let finding = read("b.rs", nested(1, LONGEST + 1).as_bytes(), "\u{a7}0")
            .err()
            .expect("too long");
        assert!(
            finding.message.contains(&format!(
                "more than {LONGEST} tokens in a row with no `,` or `;`"
            )),
            "{}",
            finding.message
        );
        // A separator starts a run anew.
        let separated = format!("const A: [u8; 2] = [{}];\n", "1, ".repeat(LONGEST * 2));
        assert!(read("c.rs", separated.as_bytes(), "\u{a7}0").is_ok());
        let finding = read("d.rs", b"fn f() { \"open }", "\u{a7}0")
            .err()
            .expect("no tokens");
        assert!(
            finding.message.ends_with("; the compiler refuses it too)"),
            "{}",
            finding.message
        );
        assert!(
            read("e.rs", "\u{feff}fn f() {}".as_bytes(), "\u{a7}0").is_ok(),
            "a byte order mark"
        );
    }

    #[test]
    fn items_each_start_a_run_and_what_recurses_on_runs_on() {
        // More tokens than a run holds, none of them a separator: items,
        // each after an attribute or a word that ends the one before.
        let items = "/// An item.\npub fn f(&self) -> bool { true }\n".repeat(LONGEST / 4);
        assert!(read("a.rs", items.as_bytes(), "§0").is_ok());
        let arms = format!(
            "fn f() {{ match x {{ {} }} }}",
            "S {} => {} ".repeat(LONGEST)
        );
        assert!(read("b.rs", arms.as_bytes(), "§0").is_ok());
        // An else if chain, casts before assignments and a for loop's
        // patterns before in go on after a group, and are counted on; so
        // are a label and a group after one, which the bound does not tell
        // from what goes on.
        for going_on in [
            format!(
                "fn f() {{ if a {{}} {}}}",
                "else if a {} ".repeat(LONGEST / 4)
            ),
            format!("fn f() {{ x {}; }}", "= {} as T ".repeat(LONGEST / 4)),
            format!("fn f() {{ {}x {{}} }}", "for S {} in ".repeat(LONGEST / 4)),
            format!("fn f() {{ {} }}", "{} 'a: loop {} ".repeat(LONGEST / 4)),
        ] {
            let finding = read("c.rs", going_on.as_bytes(), "§0")
                .err()
                .expect("too long");
            assert!(
                finding
                    .message
                    .contains("tokens in a row with no `,` or `;`"),
                "{}",
                finding.message
            );
        }
    }

    #[test]
    fn production_code_is_a_crate_s_source_outside_its_tests() {
        assert!(is_production("crates/atomos-ci/src/plan.rs"));
        assert!(!is_production("crates/atomos-ci/tests/plan.rs"));
        assert!(!is_production("crates/atomos-ci/benches/plan.rs"));
        assert!(!is_production("crates/atomos-ci/examples/plan.rs"));
        // A module's directory named as a test target's is the crate's
        // code all the same.
        assert!(is_production("crates/atomos-ci/src/tests/plan.rs"));
        assert!(is_production("crates/atomos-ci/src/examples/plan.rs"));
        assert!(is_production("crates/atomos-ci/src/benches/plan.rs"));
        assert!(is_production("crates/atomos-ci/src/bin/tests.rs"));
        assert!(!is_production("crates/atomos-ci/tests/src/plan.rs"));
        assert!(!is_production("crates/atomos-ci/src"));
        assert!(!is_production("crates/atomos-ci/data/build.rs"));
        assert!(is_production("src/plan.rs"), "a crate at the root");
        assert!(!is_production("crates/atomos-ci/Cargo.toml"));
        assert!(is_production("crates/atomos-ci/build.rs"));
        assert!(!is_production("crates/atomos-ci/data/plan.txt"));
    }

    #[test]
    fn a_file_that_is_no_rust_is_a_finding_at_its_place() {
        let finding = read("a.rs", b"fn (", "\u{a7}0").err().expect("no Rust");
        assert_eq!((finding.line, finding.column), (0, 0));
        assert!(
            finding
                .message
                .starts_with("is no Rust the rule can read (line 1, column 4"),
            "{}",
            finding.message
        );
        // Tokens the lexer reads, which are no Rust syntax: syn's answer.
        let finding = read("c.rs", b"fn f() -> {}", "\u{a7}0")
            .err()
            .expect("no item");
        assert!(
            finding
                .message
                .starts_with("is no Rust the rule can read (line 1, column ")
                && finding.message.ends_with("; the compiler refuses it too)"),
            "{}",
            finding.message
        );
        let finding = read("b.rs", &[0xff, 0xfe], "\u{a7}0")
            .err()
            .expect("no text");
        assert!(
            finding.message.contains("invalid utf-8"),
            "{}",
            finding.message
        );
        assert!(read("c.rs", b"fn f() {}", "\u{a7}0").is_ok());
    }
}
