// SPDX-License-Identifier: Apache-2.0

//! §5d rule 32 blessing (C-GOLDEN-1): a golden file is compared and written
//! by the one compare-or-bless, `atomos_testkit::golden`, and by no test of
//! its own.
//!
//! The construction: `atomos_testkit::golden::held` and `held_by` read the
//! run's mode, compare, say what differs and write where blessing -- a
//! test hands them its output and keeps no reading, writing or difference
//! message. A test that compared a golden past them would have to ask
//! whether the run blesses, or it could never be blessed, or name a mode
//! of its own to the function underneath, `golden::compared`. So the rule
//! holds where either is done: in every Rust file of `crates/`, macro
//! bodies (a property test's, an assertion's) read token by token, the variable
//! `ATOMOS_BLESS` is read -- `var` or `var_os`, by any path, given its name,
//! `golden::VARIABLE` or `VARIABLE` imported from `golden` -- only by
//! `atomos_testkit::golden` itself, and a mode is named (`Mode::asked`,
//! `Mode::Bless`, `Mode::Compare`, any `golden::Mode`) or `golden::compared`
//! called only by the harnesses' library code, the testkit's and the
//! desktop's (`crates/atomos-testkit/src/`,
//! `crates/atomos-desktop-testkit/src/`), whose compare-or-bless of a
//! picture or a translation catalogue takes the mode through to
//! `golden::compared`. Setting the variable -- `cargo xtask bless`, a test
//! that runs a blessing child -- is no reading.
//!
//! And the comparison itself: outside the harnesses, a golden file read --
//! `include_str!`, `include_bytes!`, `fs::read` or `fs::read_to_string` of
//! a path written out that holds `golden/` -- as an operand of an assertion
//! (`assert!`, `assert_eq!`, `assert_ne!` and their `debug_` forms) or of
//! `==` or `!=` is a golden compared past the function, which could never
//! be blessed and keeps a message of its own. A golden read as an input --
//! a transcript replayed, a list compiled in -- is no comparison.
//!
//! A file the rule cannot read is a finding (fail closed). What it cannot
//! see, said: the variable read through a name of another's (`let name =
//! "ATOMOS_BLESS"; var_os(name)`), `compared` and `Mode` imported by their
//! bare names and the mode made by `of`, a golden whose path is made
//! (`golden(name)`) or read into a binding first, and a comparison inside
//! another macro's body but an assertion's; review holds them.

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use syn::spanned::Spanned as _;
use syn::visit::{self, Visit};

use crate::syntax::{self, is_rust};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Rule, Set, Tree};

/// The id of the rule (decision 0279).
const ID: &str = "C-GOLDEN-1";

/// The crates.
const PLACES: &[&str] = &["crates/"];

/// The variable.
const VARIABLE: &str = "ATOMOS_BLESS";

/// The one reader of the variable.
const READER: &str = "crates/atomos-testkit/src/golden.rs";

/// The harnesses' library code, which may take the run's mode through to
/// the compare-or-bless.
const HARNESSES: &[&str] = &[
    "crates/atomos-testkit/src/",
    "crates/atomos-desktop-testkit/src/",
];

/// Two names one after the other in a path that name a mode or the
/// function underneath `held`: `Mode::asked()`, `Mode::Bless`,
/// `golden::Mode`, `golden::compared`.
const MODES: &[[&str; 2]] = &[
    ["Mode", "asked"],
    ["Mode", "Bless"],
    ["Mode", "Compare"],
    ["golden", "Mode"],
    ["golden", "compared"],
];

/// Words one of which a file the rule finds anything in holds.
const WORDS: &[&[u8]] = &[
    b"ATOMOS_BLESS",
    b"VARIABLE",
    b"asked",
    b"Bless",
    b"Compare",
    b"compared",
    b"Mode",
    b"golden/",
];

/// The assertions whose operands a golden read is compared in.
const ASSERTIONS: &[&str] = &[
    "assert",
    "assert_eq",
    "assert_ne",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
];

/// The macros that read a file in at build time.
const INCLUDES: &[&str] = &["include_str", "include_bytes"];

/// The functions of `fs` that read a file.
const READS: &[&str] = &["read", "read_to_string"];

/// What a path written out holds where it names a golden file.
const GOLDEN: &str = "golden/";

/// What a finding says.
const FOUND: &str = "a golden compared or written past the one compare-or-bless: a test holds its \
                     output by atomos_testkit::golden::held or held_by, which alone read \
                     ATOMOS_BLESS, compare and say what differs, and only the harnesses name a \
                     mode or call golden::compared";

/// Whether `tokens` hold, at any depth, a string written out that holds
/// [`GOLDEN`].
fn mentions_golden(tokens: TokenStream) -> bool {
    tokens.into_iter().any(|tree| match tree {
        TokenTree::Group(group) => mentions_golden(group.stream()),
        TokenTree::Literal(literal) => literal.to_string().contains(GOLDEN),
        TokenTree::Ident(_) | TokenTree::Punct(_) => false,
    })
}

/// Whether `tokens` read a golden file, at any depth: an include of one, or
/// `fs`'s read of one.
fn tokens_read_a_golden(tokens: TokenStream) -> bool {
    let trees: Vec<TokenTree> = tokens.into_iter().collect();
    let mut index = 0;
    while index < trees.len() {
        if let Some(TokenTree::Group(group)) = trees.get(index) {
            if tokens_read_a_golden(group.stream()) {
                return true;
            }
            index += 1;
            continue;
        }
        let Some(path) = token_path(&trees, index) else {
            index += 1;
            continue;
        };
        let last = path.names.last().map_or("", String::as_str);
        let included = INCLUDES.contains(&last)
            && matches!(trees.get(path.next), Some(TokenTree::Punct(bang)) if bang.as_char() == '!')
            && matches!(trees.get(path.next + 1), Some(TokenTree::Group(group)) if mentions_golden(group.stream()));
        let read = READS.contains(&last)
            && path.names.iter().any(|name| name == "fs")
            && matches!(trees.get(path.next), Some(TokenTree::Group(group)) if mentions_golden(group.stream()));
        if included || read {
            return true;
        }
        index = path.next;
    }
    false
}

/// Whether an expression reads a golden file: an include of one, or `fs`'s
/// read of one, anywhere in it.
struct GoldenRead {
    found: bool,
}

impl<'ast> Visit<'ast> for GoldenRead {
    fn visit_macro(&mut self, invoked: &'ast syn::Macro) {
        let name = invoked
            .path
            .segments
            .last()
            .map_or_else(String::new, |segment| segment.ident.to_string());
        self.found |= (INCLUDES.contains(&name.as_str())
            && mentions_golden(invoked.tokens.clone()))
            || tokens_read_a_golden(invoked.tokens.clone());
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(function) = &*call.func {
            let names = names(&function.path);
            let last = names.last().map_or("", String::as_str);
            if READS.contains(&last) && names.iter().any(|name| name == "fs") {
                let mut mentions = Mentions { found: false };
                for argument in &call.args {
                    mentions.visit_expr(argument);
                }
                self.found |= mentions.found;
            }
        }
        visit::visit_expr_call(self, call);
    }
}

/// Whether an expression holds a string written out that holds [`GOLDEN`].
struct Mentions {
    found: bool,
}

impl<'ast> Visit<'ast> for Mentions {
    fn visit_lit_str(&mut self, text: &'ast syn::LitStr) {
        self.found |= text.value().contains(GOLDEN);
    }

    fn visit_macro(&mut self, invoked: &'ast syn::Macro) {
        self.found |= mentions_golden(invoked.tokens.clone());
    }
}

/// Whether `expression` reads a golden file.
fn reads_a_golden(expression: &syn::Expr) -> bool {
    let mut read = GoldenRead { found: false };
    read.visit_expr(expression);
    read.found
}

/// The names of `path`, first first.
fn names(path: &syn::Path) -> Vec<String> {
    path.segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect()
}

/// Whether `names` hold two, one after the other, that name a mode.
fn names_a_mode(names: &[String]) -> bool {
    names.windows(2).any(|pair| {
        MODES
            .iter()
            .any(|mode| pair[0] == mode[0] && pair[1] == mode[1])
    })
}

/// Whether the names of a path name the testkit's constant of the
/// variable: `golden::VARIABLE`, or `VARIABLE` alone where `imported`.
fn names_the_constant(names: &[String], imported: bool) -> bool {
    names.ends_with(&["golden".to_owned(), "VARIABLE".to_owned()])
        || (imported && names == ["VARIABLE"])
}

/// Whether `argument` names the variable: its name written out, or the
/// testkit's constant of it.
fn names_the_variable(argument: &syn::Expr, imported: bool) -> bool {
    match argument {
        syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Str(text),
            ..
        }) => text.value() == VARIABLE,
        syn::Expr::Path(path) => names_the_constant(&names(&path.path), imported),
        syn::Expr::Reference(reference) => names_the_variable(&reference.expr, imported),
        _ => false,
    }
}

/// Whether `tree`, a `use` item's, imports `golden::VARIABLE` by its bare
/// name; `after` is whether the name before it is `golden`.
fn imports_the_constant(tree: &syn::UseTree, after: bool) -> bool {
    match tree {
        syn::UseTree::Path(path) => imports_the_constant(&path.tree, path.ident == "golden"),
        syn::UseTree::Name(name) => after && name.ident == "VARIABLE",
        syn::UseTree::Rename(rename) => after && rename.ident == "VARIABLE",
        syn::UseTree::Glob(_) => after,
        syn::UseTree::Group(group) => group
            .items
            .iter()
            .any(|item| imports_the_constant(item, after)),
    }
}

/// Whether a file imports `golden::VARIABLE` by its bare name anywhere.
struct Imports {
    imported: bool,
}

impl<'ast> Visit<'ast> for Imports {
    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        self.imported |= imports_the_constant(&item.tree, false);
    }
}

/// A path written in tokens: its names, first first, and where it starts.
struct TokenPath {
    names: Vec<String>,
    start: (usize, usize),
    /// The index of the token after its last name.
    next: usize,
}

/// The path of tokens that starts at `index` with a name: names joined by
/// `::`, a leading `::` not counted.
fn token_path(trees: &[TokenTree], index: usize) -> Option<TokenPath> {
    let TokenTree::Ident(first) = trees.get(index)? else {
        return None;
    };
    let mut names = vec![first.to_string()];
    let mut next = index + 1;
    while let (
        Some(TokenTree::Punct(one)),
        Some(TokenTree::Punct(two)),
        Some(TokenTree::Ident(name)),
    ) = (trees.get(next), trees.get(next + 1), trees.get(next + 2))
    {
        if one.as_char() != ':' || two.as_char() != ':' {
            break;
        }
        names.push(name.to_string());
        next += 3;
    }
    Some(TokenPath {
        names,
        start: syntax::place(first.span()),
        next,
    })
}

/// Whether the tokens of a call's parentheses name the variable at their
/// own level: its name written out, or the testkit's constant of it.
fn tokens_name_the_variable(tokens: TokenStream, imported: bool) -> bool {
    let trees: Vec<TokenTree> = tokens.into_iter().collect();
    let mut index = 0;
    while index < trees.len() {
        if let TokenTree::Literal(literal) = &trees[index]
            && literal.to_string() == format!("\"{VARIABLE}\"")
        {
            return true;
        }
        match token_path(&trees, index) {
            Some(path) => {
                if names_the_constant(&path.names, imported) {
                    return true;
                }
                index = path.next;
            }
            None => index += 1,
        }
    }
    false
}

/// What a file asks of the run's blessing, by its places: the variable
/// read, and a mode named.
struct Reader {
    /// Whether the file imports `golden::VARIABLE` by its bare name.
    imported: bool,
    read: Vec<(usize, usize)>,
    named: Vec<(usize, usize)>,
    /// Where a golden file read is compared.
    compared: Vec<(usize, usize)>,
}

impl Reader {
    /// The tokens of a macro's body, read as paths and calls: what an
    /// expression parser cannot read of them (a property test's functions,
    /// `matches!`'s patterns) is read all the same.
    fn scan(&mut self, tokens: TokenStream) {
        let trees: Vec<TokenTree> = tokens.into_iter().collect();
        let mut index = 0;
        while index < trees.len() {
            if let TokenTree::Group(group) = &trees[index] {
                self.scan(group.stream());
                index += 1;
                continue;
            }
            let Some(path) = token_path(&trees, index) else {
                index += 1;
                continue;
            };
            if names_a_mode(&path.names) {
                self.named.push(path.start);
            }
            let asserted = matches!(path.names.as_slice(), [name] if ASSERTIONS.contains(&name.as_str()))
                && matches!(trees.get(path.next), Some(TokenTree::Punct(bang)) if bang.as_char() == '!')
                && matches!(trees.get(path.next + 1), Some(TokenTree::Group(operands)) if tokens_read_a_golden(operands.stream()));
            if asserted {
                self.compared.push(path.start);
            }
            let called = matches!(
                path.names.last().map(String::as_str),
                Some("var" | "var_os")
            );
            if called
                && let Some(TokenTree::Group(arguments)) = trees.get(path.next)
                && arguments.delimiter() == Delimiter::Parenthesis
                && tokens_name_the_variable(arguments.stream(), self.imported)
            {
                self.read.push(path.start);
            }
            index = path.next;
        }
    }
}

impl<'ast> Visit<'ast> for Reader {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(function) = &*call.func {
            let names = names(&function.path);
            let last = names.last().map(String::as_str);
            if matches!(last, Some("var" | "var_os"))
                && call
                    .args
                    .iter()
                    .any(|argument| names_the_variable(argument, self.imported))
            {
                self.read.push(syntax::place(call.span()));
            }
        }
        visit::visit_expr_call(self, call);
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        if names_a_mode(&names(path)) {
            self.named.push(syntax::place(path.span()));
        }
        visit::visit_path(self, path);
    }

    fn visit_expr_binary(&mut self, binary: &'ast syn::ExprBinary) {
        if matches!(binary.op, syn::BinOp::Eq(_) | syn::BinOp::Ne(_))
            && (reads_a_golden(&binary.left) || reads_a_golden(&binary.right))
        {
            self.compared.push(syntax::place(binary.span()));
        }
        visit::visit_expr_binary(self, binary);
    }

    fn visit_macro(&mut self, invoked: &'ast syn::Macro) {
        let name = invoked
            .path
            .segments
            .last()
            .map_or_else(String::new, |segment| segment.ident.to_string());
        if ASSERTIONS.contains(&name.as_str()) && tokens_read_a_golden(invoked.tokens.clone()) {
            self.compared.push(syntax::place(invoked.path.span()));
        }
        self.scan(invoked.tokens.clone());
    }
}

/// Every reading of the variable past its reader, and every mode named
/// and golden compared past the harnesses.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, bytes) in tree.under(PLACES) {
        if !is_rust(path) || path == READER {
            continue;
        }
        // Every place the rule finds holds one of the words: a file with
        // none has none.
        let mentions = |word: &[u8]| bytes.windows(word.len()).any(|window| window == word);
        if !WORDS.iter().any(|word| mentions(word)) {
            continue;
        }
        let file = match syntax::read(path, bytes, ID) {
            Ok(file) => file,
            Err(unread) => {
                findings.push(unread);
                continue;
            }
        };
        let mut imports = Imports { imported: false };
        imports.visit_file(&file);
        let mut reader = Reader {
            imported: imports.imported,
            read: Vec::new(),
            named: Vec::new(),
            compared: Vec::new(),
        };
        reader.visit_file(&file);
        let harness = HARNESSES.iter().any(|place| path.starts_with(place));
        let mut places = reader.read;
        if !harness {
            places.extend(reader.named);
            places.extend(reader.compared);
        }
        places.sort_unstable();
        // A read whose path also names a mode is one place.
        places.dedup();
        findings.extend(places.into_iter().map(|(line, column)| Finding {
            path: path.to_owned(),
            line,
            column,
            rule: ID,
            message: FOUND.to_owned(),
        }));
    }
    findings
}

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "a golden file is compared and written by atomos_testkit::golden alone: the variable \
                ATOMOS_BLESS is read by it alone, a mode named by the harnesses alone, and no golden \
                file read is compared outside them",
    verifies: &[],
    // A construction (decision 0279): the one function is the way, and no
    // test names a mode of its own.
    class: Class::Construction,
    set: Set::Lint,
    // Each finding rests on its own file: the reader and the harnesses
    // are paths written out, no file read.
    reach: Reach::File {
        kinds: &["rs"],
        context: &[],
    },
    places: PLACES,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a test that blesses a golden of its own by the mode",
            files: &[(
                "crates/atomos-alpha/tests/golden.rs",
                "fn held(path: &Path, made: &str) {\n    \
                 if atomos_testkit::golden::Mode::asked().blesses() {\n        \
                 std::fs::write(path, made).expect(\"written\");\n    }\n}",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/tests/golden.rs",
                line: 2,
                says: "a golden compared or written past the one compare-or-bless",
            }]),
        },
        Breaker {
            name: "the variable read by its name, by the testkit's constant and in an assertion, \
                   and the mode asked through an import in a unit test",
            files: &[
                (
                    "crates/atomos-alpha/tests/seeds.rs",
                    "fn f() -> bool {\n    \
                     std::env::var_os(\"ATOMOS_BLESS\").is_some_and(|value| value == \"1\")\n}\n\
                     fn g() { assert!(env::var(atomos_testkit::golden::VARIABLE).is_err()); }",
                ),
                (
                    "crates/atomos-alpha/src/lib.rs",
                    "#[cfg(test)]\nmod tests {\n    use atomos_testkit::golden::Mode;\n    \
                     fn f() { let _ = Mode::asked(); }\n}",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/src/lib.rs",
                    line: 4,
                    says: "a golden compared or written past the one compare-or-bless",
                },
                Expected {
                    path: "crates/atomos-alpha/tests/seeds.rs",
                    line: 2,
                    says: "a golden compared or written past the one compare-or-bless",
                },
                Expected {
                    path: "crates/atomos-alpha/tests/seeds.rs",
                    line: 4,
                    says: "a golden compared or written past the one compare-or-bless",
                },
            ]),
        },
        Breaker {
            name: "a file that does not parse and asks the mode",
            files: &[(
                "crates/atomos-alpha/tests/broken.rs",
                "fn f( { Mode::asked() }",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/tests/broken.rs",
                line: 0,
                says: "is no Rust the rule can read (line 1, column 5",
            }]),
        },
        Breaker {
            name: "the variable read by its imported constant in a macro body of items and by \
                   its name in an assertion, and a mode named to the function underneath and in \
                   a pattern",
            files: &[(
                "crates/atomos-alpha/tests/blessed.rs",
                "use atomos_testkit::golden::{self, VARIABLE};\ncases! {\n    // drawn\n    \
                 fn f(x in 0..1u8) { if std::env::var_os(VARIABLE).is_some() { write(x); } }\n}\n\
                 fn g() { let _ = golden::compared(Mode::Bless, PATH, b\"x\", |_| None); }\n\
                 fn h(mode: Mode) -> bool { matches!(mode, Mode::Compare) }\n\
                 fn k() { assert!(std::env::var(\"ATOMOS_BLESS\").is_err()); }",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/tests/blessed.rs",
                    line: 4,
                    says: "a golden compared or written past the one compare-or-bless",
                },
                Expected {
                    path: "crates/atomos-alpha/tests/blessed.rs",
                    line: 6,
                    says: "a golden compared or written past the one compare-or-bless",
                },
                Expected {
                    path: "crates/atomos-alpha/tests/blessed.rs",
                    line: 6,
                    says: "a golden compared or written past the one compare-or-bless",
                },
                Expected {
                    path: "crates/atomos-alpha/tests/blessed.rs",
                    line: 7,
                    says: "a golden compared or written past the one compare-or-bless",
                },
                Expected {
                    path: "crates/atomos-alpha/tests/blessed.rs",
                    line: 8,
                    says: "a golden compared or written past the one compare-or-bless",
                },
            ]),
        },
        Breaker {
            name: "the function underneath called with a mode a test is handed, in a file that \
                   names no mode's word",
            files: &[(
                "crates/atomos-alpha/tests/judged.rs",
                "fn f(m: atomos_testkit::golden::Mode) { golden::compared(m, p, b, |_| None); }",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/tests/judged.rs",
                    line: 1,
                    says: "a golden compared or written past the one compare-or-bless",
                },
                Expected {
                    path: "crates/atomos-alpha/tests/judged.rs",
                    line: 1,
                    says: "a golden compared or written past the one compare-or-bless",
                },
            ]),
        },
        Breaker {
            name: "a golden included as text, compared in an assertion, and so within a call",
            files: &[(
                "crates/atomos-alpha/tests/strings.rs",
                "fn f() { assert_eq!(made(), include_str!(\"golden/case.txt\")); }\n\
                 fn g() { assert_eq!(made(), String::from(include_str!(\"golden/case.txt\"))); }",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/tests/strings.rs",
                    line: 1,
                    says: "a golden compared or written past the one compare-or-bless",
                },
                Expected {
                    path: "crates/atomos-alpha/tests/strings.rs",
                    line: 2,
                    says: "a golden compared or written past the one compare-or-bless",
                },
            ]),
        },
        Breaker {
            name: "a golden included as bytes, compared by ==",
            files: &[(
                "crates/atomos-alpha/tests/bytes.rs",
                "fn f() -> bool { made() == include_bytes!(\"golden/case.bin\") }",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/tests/bytes.rs",
                line: 1,
                says: "a golden compared or written past the one compare-or-bless",
            }]),
        },
        Breaker {
            name: "a golden read as text, compared in an assertion's condition",
            files: &[(
                "crates/atomos-alpha/tests/text.rs",
                "fn f() { assert!(std::fs::read_to_string(\"tests/golden/case.txt\").unwrap() == \
                 made()); }",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/tests/text.rs",
                line: 1,
                says: "a golden compared or written past the one compare-or-bless",
            }]),
        },
        Breaker {
            name: "a golden read as bytes by a path made of the package's, compared by != in a \
                   property test's body",
            files: &[(
                "crates/atomos-alpha/tests/read.rs",
                "cases! {\n    fn f(x in 0..1u8) { assert_ne!(fs::read(concat!(env!(\
                 \"CARGO_MANIFEST_DIR\"), \"/tests/golden/case.bin\")).unwrap(), made(x)); }\n}\n\
                 fn g() -> bool { std::fs::read(\"tests/golden/case.bin\").ok() != Some(made(0)) }",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/tests/read.rs",
                    line: 2,
                    says: "a golden compared or written past the one compare-or-bless",
                },
                Expected {
                    path: "crates/atomos-alpha/tests/read.rs",
                    line: 4,
                    says: "a golden compared or written past the one compare-or-bless",
                },
            ]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "the one reader, the harnesses' modes, held outputs, another mode made, another \
               constant read, the variable set and said, and its name in another call",
        files: &[
            (
                READER,
                "pub fn asked() -> Mode { Self::of(std::env::var_os(VARIABLE).as_deref()) }",
            ),
            (
                "crates/atomos-desktop-testkit/src/picture.rs",
                "fn f() { compared(Mode::asked(), path, &made, judged); }",
            ),
            (
                "crates/atomos-testkit/src/screen.rs",
                "fn f() { crate::golden::compared(golden::Mode::asked(), file, &made, judged); }",
            ),
            (
                "crates/atomos-alpha/tests/golden.rs",
                "fn f() {\n    atomos_testkit::golden::held(PATH, made);\n    \
                 let _ = Mode::of(\"picture\");\n    let _ = std::env::var_os(VARIABLE);\n    \
                 program.env(\"ATOMOS_BLESS\", \"1\");\n    \
                 assert!(said.contains(\"ATOMOS_BLESS=1\"));\n    \
                 let _ = std::env::var_os(\"ATOMOS_CI_RUN\");\n    \
                 let _ = std::env::var(&\"ATOMOS_CI_RUN\");\n    \
                 let _ = std::env::var_os(name(\"ATOMOS_BLESS\"));\n    \
                 let _ = lookup(\"ATOMOS_BLESS\");\n    let _ = asked();\n}",
            ),
            (
                "crates/atomos-desktop-testkit/src/translations/catalogues.rs",
                "fn f() { golden::compared(Mode::Bless, path, bytes, |_| None)?; }",
            ),
            (
                "crates/atomos-alpha/tests/cases.rs",
                "cases! {\n    // drawn\n    fn f(x in 0..1u8) { atomos_testkit::golden::held(PATH, \
                 [x]); }\n}",
            ),
            (
                "crates/atomos-alpha/tests/transcripts.rs",
                "const LIST: &str = include_str!(\"golden/probe/system-calls\");\n\
                 fn f() { replay(include_bytes!(\"golden/transcripts/one\")); \
                 assert_eq!(made(), std::fs::read_to_string(\"tests/fixtures/case.txt\").unwrap()); \
                 assert!(made() == other()); }",
            ),
            (
                "crates/atomos-testkit/src/judged.rs",
                "fn f() { assert_eq!(made(), include_str!(\"golden/case.txt\")); }",
            ),
            (
                "crates/atomos-alpha/tests/notes.md",
                "std::env::var_os(\"ATOMOS_BLESS\"); Mode::asked()",
            ),
        ],
        links: &[],
    }]),
};

#[cfg(test)]
mod tests {
    use super::RULE;

    /// Verifies: REQ-CI-797. Technique: fault-injection. Oracle: specification.
    #[test]
    fn what_it_finds_says_where_and_why() {
        let found = (RULE.check)(&RULE.breakers.all()[0].tree());
        assert_eq!(
            found.iter().map(ToString::to_string).collect::<Vec<_>>(),
            [
                "crates/atomos-alpha/tests/golden.rs:2:8: a golden compared or written past the \
                 one compare-or-bless: a test holds its output by \
                 atomos_testkit::golden::held or held_by, which alone read ATOMOS_BLESS, \
                 compare and say what differs, and only the harnesses name a mode or call \
                 golden::compared (C-GOLDEN-1)"
            ]
        );
    }

    /// Verifies: REQ-CI-797. Technique: partition. Oracle: specification.
    #[test]
    fn each_reading_and_asking_of_a_breaker_is_found_at_its_place() {
        let at = |index: usize| {
            (RULE.check)(&RULE.breakers.all()[index].tree())
                .iter()
                .map(|finding| (finding.path.clone(), finding.line, finding.column))
                .collect::<Vec<_>>()
        };
        // The unit test first, as the tree orders its paths.
        assert_eq!(
            at(1),
            [
                ("crates/atomos-alpha/src/lib.rs".to_owned(), 4, 22),
                ("crates/atomos-alpha/tests/seeds.rs".to_owned(), 2, 5),
                ("crates/atomos-alpha/tests/seeds.rs".to_owned(), 4, 18),
            ]
        );
        // A read inside a macro's body, the function underneath called
        // with a mode, and a mode in a pattern.
        assert_eq!(
            at(3),
            [
                ("crates/atomos-alpha/tests/blessed.rs".to_owned(), 4, 28),
                ("crates/atomos-alpha/tests/blessed.rs".to_owned(), 6, 18),
                ("crates/atomos-alpha/tests/blessed.rs".to_owned(), 6, 35),
                ("crates/atomos-alpha/tests/blessed.rs".to_owned(), 7, 43),
                ("crates/atomos-alpha/tests/blessed.rs".to_owned(), 8, 18),
            ]
        );
        // A file it cannot read is found as a whole.
        assert_eq!(
            at(2),
            [("crates/atomos-alpha/tests/broken.rs".to_owned(), 0, 0)]
        );
        // A mode handed in and the function underneath, though the file
        // holds none of the modes' words.
        assert_eq!(
            at(4),
            [
                ("crates/atomos-alpha/tests/judged.rs".to_owned(), 1, 9),
                ("crates/atomos-alpha/tests/judged.rs".to_owned(), 1, 41),
            ]
        );
        // Each form of a golden compared: at the assertion, or at the
        // comparison's first operand.
        assert_eq!(
            at(5),
            [
                ("crates/atomos-alpha/tests/strings.rs".to_owned(), 1, 10),
                ("crates/atomos-alpha/tests/strings.rs".to_owned(), 2, 10),
            ]
        );
        assert_eq!(
            at(6),
            [("crates/atomos-alpha/tests/bytes.rs".to_owned(), 1, 18)]
        );
        assert_eq!(
            at(7),
            [("crates/atomos-alpha/tests/text.rs".to_owned(), 1, 10)]
        );
        assert_eq!(
            at(8),
            [
                ("crates/atomos-alpha/tests/read.rs".to_owned(), 2, 25),
                ("crates/atomos-alpha/tests/read.rs".to_owned(), 4, 18),
            ]
        );
    }
}
