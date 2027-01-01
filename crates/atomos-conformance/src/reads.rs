// SPDX-License-Identifier: Apache-2.0

//! What a Rust file may read of the repository, as its tokens say it: the
//! string literals a path can be written in, each with whether it stands in
//! test code, and the places that climb from the crate's directory without
//! naming where they go. The affected tests' selection reads it
//! (`atomos_ci::affected`, roadmap M0.27 and M0.87), which resolves each
//! literal to the path it names.
//!
//! The file is read as the compiler lexes it ([`proc_macro2`]), so that a
//! comment is no literal -- a `//` after code and a `/* .. */` block as
//! much as a line of its own -- and a raw string is one, read for its
//! value. A documentation comment is the attribute `doc` to the lexer, and
//! no path is read by it, so its literals are passed over; every other
//! attribute's are read (`#[path = "../x.rs"]` reads a file).
//!
//! **Test code** is what a test build alone compiles ([`Literal::tests`]):
//! the item an attribute of a test stands on -- `#[test]`, and a `cfg`
//! whose predicate holds only in a test build, `#[cfg(test)]` --
//! whatever it holds. Under cargo, such an item of a crate's `src/` is
//! compiled into the crate's own unit-test program alone, never into what
//! a crate that depends on it links, so what it reads is the crate's own
//! (the study qualityconcept §4.1: 270 of the 409 reads the selection
//! counted as its dependents' too stood in such an item). An item ends
//! with the first `;`, `,` or `{..}` group after its attributes, at its
//! own depth -- `mod tests { .. }`, `fn f() { .. }`, `const X: &str =
//! "..";`, a match's arm -- so that where it is read short, at a `,` of
//! generic parameters, what follows counts as every crate's: a read
//! counted too widely tests more, never less. A module of a test declared
//! out of line, `#[cfg(test)] mod tests;`, is said as such
//! ([`Reads::test_modules`]): its file, which the caller resolves, is test
//! code whole.
//!
//! **A climb** ([`Reads::climbs`]): a statement that names the crate's
//! directory (`CARGO_MANIFEST_DIR`) and climbs from it -- `.parent()`,
//! `.ancestors()`, `.join("..")` -- up to its `;`, or a later use of a
//! name bound to that directory alone, climbing up to its `;`: where it
//! goes no literal tells.

use std::collections::BTreeSet;

use proc_macro2::{Delimiter, TokenStream, TokenTree};

use crate::syntax::{is_test_attribute_of, place, string_value_of};

/// The name of the variable cargo sets to a crate's directory.
const MANIFEST_DIRECTORY: &str = "CARGO_MANIFEST_DIR";

/// The macros that read a file named from the source file they stand in.
const INCLUDING: [&str; 2] = ["include_str", "include_bytes"];

/// A string literal of a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Literal {
    /// The line it starts on, from one.
    pub line: usize,
    /// Its value.
    pub text: String,
    /// Whether it is the path `include_str!` or `include_bytes!` reads,
    /// resolved from the file it stands in rather than from the crate's
    /// directory.
    pub included: bool,
    /// Whether it stands in test code (the module's), which the crate's
    /// own test programs alone compile.
    pub tests: bool,
}

atomos_error::error! {
    /// Why a text is no Rust the compiler lexes: what the lexer says, at its
    /// line and column, each from one; or, both naught, that the text as a
    /// whole holds more than a reading counts.
    #[error("line {line}, column {column}: {why}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unlexed {
        /// The line the lexer stopped on.
        pub line: usize,
        /// The column it stopped at.
        pub column: usize,
        /// What it said.
        pub why: String,
    }
}

impl Unlexed {
    /// The lexer's refusal `why`, at its place.
    #[must_use]
    pub fn of(why: &proc_macro2::LexError) -> Self {
        let (line, column) = place(why.span());
        Self {
            line,
            column,
            why: why.to_string(),
        }
    }

    /// A text that holds more tokens or text than a reading counts
    /// ([`crate::flat::TooLarge`]): no place of it, as the whole is refused.
    #[must_use]
    pub(crate) fn too_large() -> Self {
        Self {
            line: 0,
            column: 0,
            why: "more tokens or text than a reading counts, four thousand million".to_owned(),
        }
    }
}

/// A module declared out of line under an attribute of a test --
/// `#[cfg(test)] mod tests;` -- whose file a test build alone compiles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestModule {
    /// The modules declared in line around it, outermost first: `mod a {
    /// #[cfg(test)] mod tests; }` stands within `a`.
    pub within: Vec<String>,
    /// Its name.
    pub name: String,
    /// The file its `#[path = ".."]` names, where it has one.
    pub path: Option<String>,
}

/// What a file may read of the repository.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Reads {
    /// Its string literals, in the order they stand.
    pub literals: Vec<Literal>,
    /// Its modules of a test declared out of line, in the order they stand.
    pub test_modules: Vec<TestModule>,
    /// The lines, from one, where it climbs from its crate's directory
    /// without naming where it goes, in order, each once.
    pub climbs: Vec<usize>,
}

/// A token of a file as [`of`] walks it: its groups opened and closed
/// in line, as the text has them.
#[derive(Debug, Clone)]
enum Flat {
    /// A token that is no group.
    Token(TokenTree),
    /// A group opened, by its delimiter.
    Open(Delimiter),
    /// A group closed.
    Close,
}

/// What the text `text` of a Rust file may read of the repository.
///
/// # Errors
///
/// The text is no Rust the compiler lexes: what the lexer says, with its
/// line and column.
pub fn of(text: &str) -> Result<Reads, Unlexed> {
    let tokens: TokenStream = text
        .parse()
        .map_err(|why: proc_macro2::LexError| Unlexed::of(&why))?;
    let mut flat = Vec::new();
    flattened(tokens.clone(), &mut flat);
    let mut read = Reads::default();
    walked(tokens, false, &[], &mut read);
    read.climbs = climbs(&flat);
    Ok(read)
}

/// The literals of `tokens` added to `read`, each in test code where
/// `tests` says the tokens are, or the item it stands in is a test's; and
/// its modules of a test declared out of line, `within` the modules
/// declared in line around the tokens.
fn walked(tokens: TokenStream, tests: bool, within: &[String], read: &mut Reads) {
    let tokens: Vec<TokenTree> = tokens.into_iter().collect();
    // Whether an attribute of a test stands on the item now read, and the
    // file a `path` attribute of it names.
    let mut tested = false;
    let mut pathed: Option<String> = None;
    let mut index = 0;
    while let Some(token) = tokens.get(index) {
        match token {
            TokenTree::Punct(hash) if hash.as_char() == '#' => {
                let inner = matches!(tokens.get(index + 1), Some(TokenTree::Punct(bang)) if bang.as_char() == '!');
                let at = index + 1 + usize::from(inner);
                if let Some(TokenTree::Group(attribute)) = tokens.get(at)
                    && attribute.delimiter() == Delimiter::Bracket
                {
                    let body: Vec<TokenTree> = attribute.stream().into_iter().collect();
                    if !inner && is_test_attribute_of(attribute.stream()) {
                        tested = true;
                    }
                    if !inner && let Some(path) = path_of(&body) {
                        pathed = Some(path);
                    }
                    if !is_documentation(&body) {
                        walked(attribute.stream(), tests || tested, within, read);
                    }
                    index = at + 1;
                    continue;
                }
            }
            TokenTree::Literal(literal) => {
                if let Some(text) = string_value_of(token) {
                    read.literals.push(Literal {
                        line: literal.span().start().line,
                        text,
                        included: false,
                        tests: tests || tested,
                    });
                }
            }
            // `mod name;`: a module declared out of line, its file a
            // test's where an attribute of a test stands on it.
            TokenTree::Ident(word) if word == "mod" => {
                if let (Some(TokenTree::Ident(name)), Some(TokenTree::Punct(end))) =
                    (tokens.get(index + 1), tokens.get(index + 2))
                    && end.as_char() == ';'
                    && tested
                {
                    read.test_modules.push(TestModule {
                        within: within.to_vec(),
                        name: name.to_string(),
                        path: pathed.take(),
                    });
                }
            }
            TokenTree::Group(group) => {
                let including = index >= 2
                    && matches!(&tokens[index - 1], TokenTree::Punct(bang) if bang.as_char() == '!')
                    && matches!(&tokens[index - 2], TokenTree::Ident(name) if INCLUDING.iter().any(|macro_name| name == macro_name))
                    && group.delimiter() == Delimiter::Parenthesis;
                // `mod name { .. }`: the module its tokens stand within.
                let before_it = |back: usize| index.checked_sub(back).and_then(|at| tokens.get(at));
                let module = match (before_it(2), before_it(1)) {
                    (Some(TokenTree::Ident(word)), Some(TokenTree::Ident(name)))
                        if word == "mod" && group.delimiter() == Delimiter::Brace =>
                    {
                        Some(name.to_string())
                    }
                    _ => None,
                };
                let inside: Vec<String> = within.iter().cloned().chain(module).collect();
                let before = read.literals.len();
                walked(group.stream(), tests || tested, &inside, read);
                if including
                    && let Some(first) = group.stream().into_iter().next()
                    && string_value_of(&first).is_some()
                    && let Some(path) = read.literals.get_mut(before)
                {
                    path.included = true;
                }
                // An item that ends with its body.
                if group.delimiter() == Delimiter::Brace {
                    tested = false;
                    pathed = None;
                }
            }
            TokenTree::Punct(end) if matches!(end.as_char(), ';' | ',') => {
                tested = false;
                pathed = None;
            }
            _ => {}
        }
        index += 1;
    }
}

/// The file a `path` attribute names, from its tokens within its brackets,
/// `body`: `path = ".."`.
fn path_of(body: &[TokenTree]) -> Option<String> {
    match body {
        [TokenTree::Ident(name), TokenTree::Punct(equals), value]
            if name == "path" && equals.as_char() == '=' =>
        {
            string_value_of(value)
        }
        _ => None,
    }
}

/// Whether an attribute's tokens within its brackets, `body`, are a
/// documentation comment's: `doc = ".."`.
fn is_documentation(body: &[TokenTree]) -> bool {
    matches!(body, [TokenTree::Ident(name), TokenTree::Punct(equals), ..]
        if name == "doc" && equals.as_char() == '=')
}

/// `tokens` laid out in `flat` as the text has them, each group's tokens
/// between its opening and its closing.
fn flattened(tokens: TokenStream, flat: &mut Vec<Flat>) {
    for token in tokens {
        if let TokenTree::Group(group) = token {
            flat.push(Flat::Open(group.delimiter()));
            flattened(group.stream(), flat);
            flat.push(Flat::Close);
        } else {
            flat.push(Flat::Token(token));
        }
    }
}

/// The line a token starts on; none for a group's mark.
fn line_of(flat: &Flat) -> Option<usize> {
    match flat {
        Flat::Token(token) => Some(token.span().start().line),
        Flat::Open(_) | Flat::Close => None,
    }
}

/// Whether `flat` names the crate's directory: `"CARGO_MANIFEST_DIR"`,
/// as `env!` and `var` are handed it.
fn names_the_directory(flat: &Flat) -> bool {
    matches!(flat, Flat::Token(token) if string_value_of(token).as_deref() == Some(MANIFEST_DIRECTORY))
}

/// Whether `flat` is the punctuation `character`.
fn is(flat: Option<&Flat>, character: char) -> bool {
    matches!(flat, Some(Flat::Token(TokenTree::Punct(punct))) if punct.as_char() == character)
}

/// Whether `flat` is the word `word`.
fn is_word(flat: Option<&Flat>, word: &str) -> bool {
    matches!(flat, Some(Flat::Token(TokenTree::Ident(name))) if name == word)
}

/// Where the statement from `from` ends: its `;`, the end of the block
/// it stands in -- a name of a struct's field, of a pattern, is a statement
/// of none, and reads nothing of what follows its item -- or the file's
/// end.
fn statement_end(flat: &[Flat], from: usize) -> usize {
    // The groups open at `from`, the innermost last.
    let mut open: Vec<Delimiter> = Vec::new();
    for each in flat.iter().take(from) {
        match each {
            Flat::Open(delimiter) => open.push(*delimiter),
            Flat::Close => {
                open.pop();
            }
            Flat::Token(_) => {}
        }
    }
    let mut depth = 0_usize;
    for (at, each) in flat.iter().enumerate().skip(from) {
        match each {
            Flat::Token(_) if is(Some(each), ';') => return at,
            Flat::Open(_) => depth += 1,
            Flat::Close if depth > 0 => depth -= 1,
            Flat::Close if open.pop() == Some(Delimiter::Brace) => return at,
            Flat::Token(_) | Flat::Close => {}
        }
    }
    flat.len()
}

/// Whether `flat` climbs from `from` to `to`: `.parent(`, `.ancestors(`,
/// or `.join("..")`.
fn climbed(flat: &[Flat], from: usize, to: usize) -> bool {
    (from..to).any(|at| {
        is(flat.get(at), '.')
            && (((is_word(flat.get(at + 1), "parent") || is_word(flat.get(at + 1), "ancestors"))
                && matches!(flat.get(at + 2), Some(Flat::Open(Delimiter::Parenthesis))))
                || (is_word(flat.get(at + 1), "join")
                    && matches!(flat.get(at + 2), Some(Flat::Open(Delimiter::Parenthesis)))
                    && matches!(flat.get(at + 3), Some(Flat::Token(token)) if string_value_of(token).as_deref() == Some(".."))
                    && matches!(flat.get(at + 4), Some(Flat::Close))))
    })
}

/// The lines where `flat` climbs from the crate's directory ([`Reads::climbs`]).
fn climbs(flat: &[Flat]) -> Vec<usize> {
    let mut found = BTreeSet::new();
    for (at, each) in flat.iter().enumerate() {
        if names_the_directory(each) && climbed(flat, at + 1, statement_end(flat, at + 1)) {
            found.extend(line_of(each));
        }
        // A name bound to the directory alone: `let`, `const` or `static`,
        // its value up to its `;` naming the directory and no other text.
        if !(is_word(Some(each), "let")
            || is_word(Some(each), "const")
            || is_word(Some(each), "static"))
        {
            continue;
        }
        let named = at + 1 + usize::from(is_word(flat.get(at + 1), "mut"));
        let Some(Flat::Token(TokenTree::Ident(name))) = flat.get(named) else {
            continue;
        };
        let end = statement_end(flat, named);
        let Some(equals) = (named + 1..end).find(|place| is(flat.get(*place), '=')) else {
            continue;
        };
        let value = &flat[equals + 1..end];
        let texts: Vec<String> = value
            .iter()
            .filter_map(|each| match each {
                Flat::Token(token) => string_value_of(token),
                Flat::Open(_) | Flat::Close => None,
            })
            .collect();
        if texts.is_empty() || texts.iter().any(|text| text != MANIFEST_DIRECTORY) {
            continue;
        }
        for (place, used) in flat.iter().enumerate().skip(end) {
            if matches!(used, Flat::Token(TokenTree::Ident(word)) if word == name)
                && climbed(flat, place + 1, statement_end(flat, place + 1))
            {
                found.extend(line_of(used));
            }
        }
    }
    found.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::{Literal, TestModule, Unlexed, of};

    /// The literals of `text`, each as its line, its value, whether it is
    /// included and whether it stands in test code.
    fn literals(text: &str) -> Vec<(usize, String, bool, bool)> {
        of(text)
            .expect("lexed")
            .literals
            .into_iter()
            .map(
                |Literal {
                     line,
                     text,
                     included,
                     tests,
                 }| (line, text, included, tests),
            )
            .collect()
    }

    /// Verifies: REQ-CI-6154. Technique: example -- an inclusion, the
    /// crate's directory joined, a raw string. Oracle: the literals as
    /// the source writes them, by hand.
    #[test]
    fn a_literal_is_read_with_its_line_and_whether_it_is_included() {
        assert_eq!(
            literals(
                "const A: &str = include_str!(\"../../docs/a.md\");\n\
                 fn f() { let p = concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/../x\"); }\n\
                 const R: &str = r\"../raw\";\n"
            ),
            vec![
                (1, "../../docs/a.md".to_owned(), true, false),
                (2, "CARGO_MANIFEST_DIR".to_owned(), false, false),
                (2, "/../x".to_owned(), false, false),
                (3, "../raw".to_owned(), false, false),
            ]
        );
    }

    /// Verifies: REQ-CI-6154. Technique: equivalence partitioning -- a
    /// line comment, one after code, a block comment, documentation, an
    /// attribute that reads a file. Oracle: the lexer -- none of the
    /// comments is a token, the attribute's literal is one.
    #[test]
    fn a_comment_and_a_documentation_comment_hold_no_literal() {
        assert_eq!(
            literals(
                "// \"../a\"\nfn f() {} // \"../b\"\n/* \"../c\" */\n/// \"../d\"\nfn g() {}\n\
                 #[path = \"../e.rs\"]\nmod e;\n"
            ),
            vec![(6, "../e.rs".to_owned(), false, false)]
        );
    }

    /// Verifies: REQ-CI-6154. Technique: equivalence partitioning -- a
    /// test module, a test function, a test constant ended by its `;`,
    /// `not(test)`, a test attribute on a statement, `all(test, unix)`.
    /// Oracle: what a test build alone compiles, by hand.
    #[test]
    fn what_a_test_item_holds_is_test_code_and_what_follows_it_is_not() {
        assert_eq!(
            literals(
                "#[cfg(test)]\nmod tests { const A: &str = \"a\"; }\n\
                 const B: &str = \"b\";\n\
                 #[test]\nfn t() { let c = \"c\"; }\n\
                 #[cfg(test)]\nconst D: &str = \"d\";\nconst E: &str = \"e\";\n\
                 #[cfg(not(test))]\nconst F: &str = \"f\";\n\
                 fn g() {\n    #[cfg(test)]\n    let h = \"h\";\n    let i = \"i\";\n}\n\
                 #[cfg(all(test, unix))]\nfn j() { \"j\"; }\n"
            )
            .into_iter()
            .map(|(_, text, _, tests)| (text, tests))
            .collect::<Vec<_>>(),
            [
                ("a", true),
                ("b", false),
                ("c", true),
                ("d", true),
                ("e", false),
                ("f", false),
                ("h", true),
                ("i", false),
                ("j", true),
            ]
            .map(|(text, tests)| (text.to_owned(), tests))
        );
    }

    /// Verifies: REQ-CI-6154. Technique: boundary -- a `#` that opens no
    /// attribute, in a macro's pattern, and a bracket after it. Oracle: the
    /// literals stand as the tokens hold them: the macro's literal is read,
    /// and nothing after the `#` is taken for a test's attribute.
    #[test]
    fn a_hash_that_opens_no_attribute_is_a_token_like_any() {
        assert_eq!(
            literals("macro_rules! m { (# $x:tt) => { \"m\" }; }\nfn f() { let a = [\"a\"]; }\n"),
            [
                (1, "m".to_owned(), false, false),
                (2, "a".to_owned(), false, false)
            ]
        );
    }

    /// Verifies: REQ-CI-6154. Technique: equivalence partitioning over a
    /// module declared out of line -- under `#[cfg(test)]` at the file's
    /// top, with a `path` attribute, within a module in line, one under no
    /// attribute of a test, a module in line under `#[cfg(test)]`, a
    /// `path` attribute that went with an item of no module, and a `mod`
    /// at the file's end. Oracle: rustc's reference (modules): the
    /// out-of-line modules of a test are said, each with the modules
    /// around it and its path; the others are not (the review of 6b,
    /// finding 2).
    #[test]
    fn a_module_of_a_test_declared_out_of_line_is_said_with_where_it_stands() {
        let read = of("#[cfg(test)]\nmod tests;\n\
             #[cfg(test)]\n#[path = \"other/t.rs\"]\nmod pathed;\n\
             mod outer { pub mod inner { #[cfg(test)] mod deep; } }\n\
             mod plain;\n\
             #[cfg(test)]\nmod inline { const A: &str = \"a\"; }\n\
             #[path = \"x.rs\"]\nconst B: u8 = 0;\n#[cfg(test)]\nmod after;\n\
             mod")
        .expect("lexed");
        let module = |within: &[&str], name: &str, path: Option<&str>| TestModule {
            within: within.iter().map(|each| (*each).to_owned()).collect(),
            name: name.to_owned(),
            path: path.map(str::to_owned),
        };
        assert_eq!(
            read.test_modules,
            [
                module(&[], "tests", None),
                module(&[], "pathed", Some("other/t.rs")),
                module(&["outer", "inner"], "deep", None),
                module(&[], "after", None),
            ]
        );
    }

    /// Verifies: REQ-CI-6154. Technique: boundary -- bindings that name no
    /// single name: a tuple's, and a `let` at the file's end. Oracle: no
    /// climb is read from them, and their literals stand as any.
    #[test]
    fn a_binding_of_no_single_name_climbs_nowhere() {
        let read = of("fn f() { let (a, b) = (\"x\", \"y\"); }\nconst C: &str = \"c\";\nlet")
            .expect("lexed");
        assert_eq!(read.climbs, Vec::<usize>::new());
        assert_eq!(
            read.literals
                .iter()
                .map(|literal| literal.text.as_str())
                .collect::<Vec<_>>(),
            ["x", "y", "c"]
        );
    }

    /// Verifies: REQ-CI-6154. Technique: partition of what a flattened
    /// file holds -- a token, a group's opening and its closing. Oracle: a
    /// line is a token's alone; a group's mark has none.
    #[test]
    fn a_line_is_a_token_s_and_no_group_mark_s() {
        use proc_macro2::{Delimiter, TokenStream, TokenTree};

        let tokens: TokenStream = "\n\nnamed".parse().expect("lexed");
        let token: TokenTree = tokens.into_iter().next().expect("a token");
        assert_eq!(super::line_of(&super::Flat::Token(token)), Some(3));
        assert_eq!(super::line_of(&super::Flat::Open(Delimiter::Brace)), None);
        assert_eq!(super::line_of(&super::Flat::Close), None);
    }

    /// Verifies: REQ-CI-6154. Technique: error guessing -- an
    /// unterminated string. Oracle: the lexer's refusal, with its place.
    #[test]
    fn a_file_the_compiler_does_not_lex_is_said_with_its_place() {
        let said = of("fn f() {\n    \"open\n").expect_err("refused");
        assert!(said.line >= 1 && said.column >= 1, "{said:?}");
        assert_eq!(
            said.to_string(),
            format!("line {}, column {}: {}", said.line, said.column, said.why)
        );
    }

    /// The climbs of the affected selection's first cases (ci/affected.py's
    /// CLIMBED, which the port keeps as its oracle).
    const CLIMBED: [(&str, &[usize]); 13] = [
        (
            "let root = Path::new(env!(\"CARGO_MANIFEST_DIR\")).parent().unwrap();",
            &[1],
        ),
        (
            "let r = Path::new(env!(\"CARGO_MANIFEST_DIR\"))\n    .ancestors()\n    .nth(2);",
            &[1],
        ),
        (
            "let r = Path::new(env!(\"CARGO_MANIFEST_DIR\")).join(\"..\").join(\"..\");",
            &[1],
        ),
        (
            "let a = 1;\nlet d = Path::new(env!(\"CARGO_MANIFEST_DIR\")).join(\"../../docs\");\n\
             let p = d.parent();",
            &[],
        ),
        ("// Path::new(env!(\"CARGO_MANIFEST_DIR\")).parent()", &[]),
        (
            "let f = concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/tests/x\");",
            &[],
        ),
        (
            "let here = Path::new(env!(\"CARGO_MANIFEST_DIR\"));\nlet up = here\n    .parent();",
            &[2],
        ),
        (
            "const HERE: &str = env!(\"CARGO_MANIFEST_DIR\");\nfn f() { Path::new(HERE); }\n\
             fn g() { PathBuf::from(HERE).join(\"..\"); }",
            &[3],
        ),
        (
            "let here = Path::new(env!(\"CARGO_MANIFEST_DIR\"));\nlet d = here.join(\"../../docs\");\n\
             let p = d.parent();",
            &[],
        ),
        (
            "let docs = Path::new(env!(\"CARGO_MANIFEST_DIR\")).join(\"../../docs\");\n\
             let up = docs.parent();",
            &[],
        ),
        (
            "let path = Path::new(env!(\"CARGO_MANIFEST_DIR\"))\n    .join(\"tests/golden\");\n\
             create_dir_all(path.parent());",
            &[],
        ),
        (
            "const CHECKOUT: &str = env!(\"CARGO_MANIFEST_DIR\");\nlet up = Path::new(CHECKOUT).parent();",
            &[2],
        ),
        (
            "const CHECKOUT: &str = env!(\"CARGO_MANIFEST_DIR\");\nlet x = Path::new(CHECKOUT).join(\"x\");",
            &[],
        ),
    ];

    /// Verifies: REQ-CI-486. Technique: differential -- the cases
    /// `ci/affected.py` held itself to before each answer (CLIMBED).
    /// Oracle: its answers, kept as the cases' second column.
    #[test]
    fn a_climb_from_the_crate_s_directory_is_found_where_the_first_selection_found_it() {
        for (text, lines) in CLIMBED {
            assert_eq!(of(text).expect("lexed").climbs, lines, "{text}");
        }
    }

    /// Verifies: REQ-CI-6154. Technique: boundary of a statement -- a name
    /// bound to the crate's directory in one function and the same word a
    /// field's name in another item, a climb after that item; and a
    /// statement the file ends in. Oracle: `verdict::base`'s error type,
    /// which the selection refused as a climb to the root (stage 2 of
    /// 2026-12-29): a statement ends with the block it stands in, so that
    /// the field climbs nowhere; one the file ends in climbs to its end.
    #[test]
    fn a_statement_ends_with_the_block_it_stands_in() {
        let text = "fn f() { let directory = env(\"CARGO_MANIFEST_DIR\"); }\n\
                    enum E { No { directory: String } }\n\
                    fn g(p: &Path) -> Option<&Path> { p.parent() }\n";
        assert_eq!(of(text).expect("lexed").climbs, Vec::<usize>::new());
        let unended = "const D: &str = env!(\"CARGO_MANIFEST_DIR\")\n    .parent()";
        assert_eq!(of(unended).expect("lexed").climbs, [1]);
    }

    /// Verifies: REQ-CI-6155. Technique: example -- the one refusal that is
    /// not the lexer's. Oracle: the words of the reading's bound, at no
    /// place.
    #[test]
    fn a_text_too_large_to_read_is_refused_as_a_whole() {
        assert_eq!(
            Unlexed::too_large().to_string(),
            "line 0, column 0: more tokens or text than a reading counts, four thousand million"
        );
    }
}
