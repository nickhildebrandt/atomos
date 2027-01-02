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
//! `golden::compared`. Setting the variable -- `cargo xtask build golden`, a test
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
//!
//! C-GOLDEN-2, beside it: every golden file is a test's. A golden file is a
//! file of the crates beneath a directory named `golden`, but a `README`
//! that says what its directory's goldens are ([`is_golden`]);
//! `golden::compared` records each it holds an output to where a blessing
//! run names a record, and `cargo xtask build golden` writes each it read
//! into the register [`REGISTER`] with the test that read it -- and a run
//! of every test of a crate takes away the crate's goldens no test read,
//! with their rows. The rule holds the goldens and the rows to one set
//! (class P): a golden no row names is one no blessing run saw a test read,
//! and a row whose golden is not there names nothing.

use std::collections::{BTreeMap, BTreeSet};

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use syn::spanned::Spanned as _;
use syn::visit::{self, Visit};

use crate::syntax::{self, is_rust};
use crate::{Case, Class, Finding, Reach, Reads, Rule, Set, Tree};

/// The id of the rule (decision 0279).
const ID: &str = "C-GOLDEN-1";

/// The id of the rule that every golden file is a test's.
const REGISTERED_ID: &str = "C-GOLDEN-2";

/// The register of the goldens: each golden file of the crates, and a
/// test a blessing run saw read it.
pub const REGISTER: &str = "ci/goldens.tsv";

/// What the register says of itself, above its rows.
const HEAD: &str = "\
# Every golden file of the crates -- a file beneath a directory named
# `golden` -- with a test a blessing run saw hold an output to it, by the
# lists' identity of a test target: <crate>/<lib|bin|test>/<target>
# (CONTRIBUTING \u{a7}5d rule 32). `cargo xtask build golden` writes the
# rows: a run adds each golden its tests read; a run of every test of one
# target at the release's tier that passed, skipped none and read a golden
# drops that target's rows of goldens it no longer read, and any other run
# of one target keeps them and names each, with why; a run of every test
# of a crate, `cargo xtask build golden --package PACKAGE` with no test
# named, takes away the crate's goldens that no test read, with their
# rows; and a row whose golden is gone goes at any run. The lint stage
# holds the goldens and the rows to one set (C-GOLDEN-2).
# kind: data
# columns:\tgolden\ttest
";

/// The names of a file beside goldens that says what they are, and is
/// none of them.
const READMES: &[&str] = &["README", "README.md"];

/// Whether `path`, from the repository's root, is a golden file: a file
/// of a crate beneath a directory named `golden`, but a `README` there.
#[must_use]
pub fn is_golden(path: &str) -> bool {
    path.strip_prefix("crates/").is_some_and(|within| {
        let mut parts: Vec<&str> = within.split('/').collect();
        // The file's own name, and the crate's directory, are no
        // directory beneath the crate.
        let name = parts.pop().unwrap_or_default();
        !READMES.contains(&name) && parts.iter().skip(1).any(|part| *part == "golden")
    })
}

/// The places beneath a `golden` directory that the Rust `source` names in
/// a string it writes out, read by its tokens as the compiler reads them:
/// each string's text after its last `golden/`, the rest of a golden's
/// path -- a file, or a directory's every file --, cut to its directory
/// where a format's field `{` stands for a name; and the empty place,
/// every golden, for a string that ends in `golden` or names a field in
/// no directory beneath it (`.join("golden")`,
/// `format!("tests/golden/{case}")`). None where the source does not lex.
#[must_use]
pub fn declared(source: &str) -> Option<BTreeSet<String>> {
    fn strings(tokens: TokenStream, found: &mut Vec<String>) {
        for tree in tokens {
            match tree {
                TokenTree::Group(group) => strings(group.stream(), found),
                TokenTree::Literal(literal) => {
                    if let Ok(text) = syn::parse_str::<syn::LitStr>(&literal.to_string()) {
                        found.push(text.value());
                    }
                }
                TokenTree::Ident(_) | TokenTree::Punct(_) => {}
            }
        }
    }
    let mut found = Vec::new();
    strings(source.parse::<TokenStream>().ok()?, &mut found);
    Some(
        found
            .iter()
            .filter_map(|text| {
                if text.ends_with("golden") {
                    return Some(String::new());
                }
                let at = text.rfind(GOLDEN)?;
                let rest = &text[at + GOLDEN.len()..];
                // A field stands for any name: its directory is the place.
                Some(match rest.find('{') {
                    Some(field) => rest[..field]
                        .rfind('/')
                        .map_or_else(String::new, |slash| rest[..=slash].to_owned()),
                    None => rest.to_owned(),
                })
            })
            .collect(),
    )
}

/// The rows of the register `text`, in their order: each golden's path,
/// the test that read it, and the row's line, read as every list of `ci/`
/// a program writes is, without a reason ([`crate::lists`]): a row out of
/// its declaration is C-LISTS-1's finding and no row here.
#[must_use]
pub fn registered(text: &str) -> Vec<(usize, String, String)> {
    let Ok(declaration) = atomos_tsv::declaration::declared(text, true) else {
        return Vec::new();
    };
    atomos_tsv::list::rows(text, &declaration)
        .0
        .into_iter()
        .filter_map(|row| {
            let named: Vec<&str> = row.named().collect();
            let [golden, reader] = named.as_slice() else {
                return None;
            };
            Some((row.line, (*golden).to_owned(), (*reader).to_owned()))
        })
        .collect()
}

/// The register written of `rows`, each golden and the test that read it,
/// in the order of the goldens' paths.
#[must_use]
pub fn register(rows: &BTreeMap<String, String>) -> String {
    let mut text = HEAD.to_owned();
    for (golden, test) in rows {
        text.push_str(golden);
        text.push('\t');
        text.push_str(test);
        text.push('\n');
    }
    text
}

/// The feature a test target that needs a machine of QEMU's is gated on.
pub const QEMU: &str = "qemu";

/// Whether `golden`, a golden file's path, is beneath one of `places`, as
/// [`declared`] says them: the rest of its path after its `golden/` is
/// one, or begins with one that is a directory, or the place is empty.
#[must_use]
pub fn held_by_declaration(golden: &str, places: &BTreeSet<String>) -> bool {
    golden.split_once("/golden/").is_some_and(|(_, rest)| {
        places.iter().any(|place| {
            rest == place.as_str()
                || place.is_empty()
                || rest
                    .strip_prefix(place.as_str())
                    .is_some_and(|after| place.ends_with('/') || after.starts_with('/'))
        })
    })
}

/// The path `relative` names from the directory `directory`, its `.` and
/// `..` read: a path of the tree, as Cargo and the compiler resolve it.
fn joined(directory: &str, relative: &str) -> String {
    let mut parts: Vec<&str> = directory
        .split('/')
        .filter(|part| !part.is_empty())
        .collect();
    for part in relative.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    let path = parts.join("/");
    if directory.starts_with('/') {
        format!("/{path}")
    } else {
        path
    }
}

/// The modules a file's `tokens` declare to be read from files, each with
/// the file it is read from as the compiler finds it through `read` --
/// `<base>/<name>.rs` or `<base>/<name>/mod.rs`, or its `#[path]` from
/// `directory` -- and whether that file is read as a `mod.rs` is, whose
/// modules lie beside it; an inline module's, `mod name { ... }`, beneath
/// its name.
fn modules_declared(
    tokens: TokenStream,
    directory: &str,
    base: &str,
    read: &dyn Fn(&str) -> Option<Vec<u8>>,
    found: &mut Vec<(String, bool)>,
) {
    let trees: Vec<TokenTree> = tokens.into_iter().collect();
    let mut path: Option<String> = None;
    let mut at = 0;
    while let Some(tree) = trees.get(at) {
        match tree {
            TokenTree::Punct(punct) if punct.as_char() == '#' => {
                if let Some(TokenTree::Group(attribute)) = trees.get(at + 1) {
                    let words: Vec<TokenTree> = attribute.stream().into_iter().collect();
                    if let [
                        TokenTree::Ident(name),
                        TokenTree::Punct(_),
                        TokenTree::Literal(value),
                    ] = words.as_slice()
                        && name == "path"
                    {
                        path = syn::parse_str::<syn::LitStr>(&value.to_string())
                            .ok()
                            .map(|text| text.value());
                    }
                    at += 1;
                }
            }
            TokenTree::Ident(word) if word == "mod" => {
                let (Some(TokenTree::Ident(name)), next) = (trees.get(at + 1), trees.get(at + 2))
                else {
                    at += 1;
                    continue;
                };
                if let Some(TokenTree::Group(body)) = next {
                    let beneath = format!("{base}/{name}");
                    modules_declared(body.stream(), &beneath, &beneath, read, found);
                } else if let Some(path) = path.take() {
                    found.push((joined(directory, &path), true));
                } else {
                    let alone = format!("{base}/{name}.rs");
                    if read(&alone).is_some() {
                        found.push((alone, false));
                    } else {
                        found.push((format!("{base}/{name}/mod.rs"), true));
                    }
                }
                path = None;
                at += 2;
            }
            TokenTree::Punct(punct) if punct.as_char() == ';' => path = None,
            _ => {}
        }
        at += 1;
    }
}

/// Every Rust file of the crate root `root` -- a test target's file -- and
/// the files of the modules it takes in, by `mod` and `#[path]`, as
/// `read` gives each file's bytes: what a target compiles, and no file of
/// its directory it does not take in.
#[must_use]
pub fn modules_of(root: &str, read: &dyn Fn(&str) -> Option<Vec<u8>>) -> BTreeSet<String> {
    modules_and_unread(root, read).0
}

/// What [`modules_of`] gives, and beside it each file the walk took in
/// that `read` gave no bytes of -- the root, or a module's file, missing
/// or not readable.
#[must_use]
pub fn modules_and_unread(
    root: &str,
    read: &dyn Fn(&str) -> Option<Vec<u8>>,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let (mut taken, mut unread) = (BTreeSet::new(), BTreeSet::new());
    let mut waiting = vec![(root.to_owned(), true)];
    while let Some((file, beside)) = waiting.pop() {
        if taken.contains(&file) || unread.contains(&file) {
            continue;
        }
        let Some(bytes) = read(&file) else {
            unread.insert(file);
            continue;
        };
        taken.insert(file.clone());
        let Ok(tokens) = String::from_utf8_lossy(&bytes).parse::<TokenStream>() else {
            continue;
        };
        let directory = file.rsplit_once('/').map_or("", |(directory, _)| directory);
        let base = if beside {
            directory.to_owned()
        } else {
            file.strip_suffix(".rs").unwrap_or(&file).to_owned()
        };
        modules_declared(tokens, directory, &base, read, &mut waiting);
    }
    (taken, unread)
}

/// The places beneath `golden` that a crate's test targets needing a
/// machine of QEMU's declare, by the crate's directory (`crates/<crate>/`):
/// for each test target gated on [`QEMU`] -- its root file,
/// `tests/<target>.rs`, by its attributes, or its manifest's `[[test]]` by
/// `required-features` --, what its root file and the modules it takes in
/// declare ([`modules_of`]), every golden where one does not lex (fail
/// closed); another test's files declare nothing. A golden of a QEMU test
/// is held by the path its test declares, as no run of the commit's tiers
/// boots it.
#[must_use]
pub fn declared_by_qemu(files: &[(&str, &[u8])]) -> BTreeMap<String, BTreeSet<String>> {
    let bytes_of: BTreeMap<&str, &[u8]> = files.iter().copied().collect();
    let read = |path: &str| bytes_of.get(path).map(|bytes| bytes.to_vec());
    let mut places: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for &(path, bytes) in files {
        let Some((name, rest)) = path
            .strip_prefix("crates/")
            .and_then(|within| within.split_once('/'))
        else {
            continue;
        };
        let directory = format!("crates/{name}/");
        let roots: Vec<String> = if rest == "Cargo.toml" {
            qemu_tests(bytes)
                .into_iter()
                .map(|root| format!("{directory}{root}"))
                .collect()
        } else {
            let is_root = rest
                .strip_prefix("tests/")
                .is_some_and(|root| !root.contains('/') && is_rust(root));
            let gated = is_root
                && crate::target_gates::of_file(path, bytes).is_ok_and(|gate| gate.contains(QEMU));
            if gated {
                vec![path.to_owned()]
            } else {
                Vec::new()
            }
        };
        for root in roots {
            // A target of a directory of its own: its `main.rs`.
            let root = if bytes_of.contains_key(root.as_str()) {
                root
            } else {
                format!("{}/main.rs", root.strip_suffix(".rs").unwrap_or(&root))
            };
            for file in modules_of(&root, &read) {
                let named = bytes_of
                    .get(file.as_str())
                    .and_then(|bytes| declared(&String::from_utf8_lossy(bytes)))
                    .unwrap_or_else(|| BTreeSet::from([String::new()]));
                places.entry(directory.clone()).or_default().extend(named);
            }
        }
    }
    places
}

/// The root files, from the crate's directory, of the test targets a
/// crate's manifest `bytes` gates on [`QEMU`]: each `[[test]]` whose
/// `required-features` hold it, by its `path` or `tests/<name>.rs`.
#[must_use]
pub fn qemu_tests(bytes: &[u8]) -> Vec<String> {
    let Ok(manifest) = toml::from_str::<toml::Table>(&String::from_utf8_lossy(bytes)) else {
        return Vec::new();
    };
    let tests = manifest.get("test").and_then(toml::Value::as_array);
    tests
        .into_iter()
        .flatten()
        .filter(|test| {
            test.get("required-features")
                .and_then(toml::Value::as_array)
                .is_some_and(|features| {
                    features
                        .iter()
                        .any(|feature| feature.as_str() == Some(QEMU))
                })
        })
        .filter_map(|test| {
            let path = test.get("path").and_then(toml::Value::as_str);
            let name = test.get("name").and_then(toml::Value::as_str)?;
            Some(path.map_or_else(|| format!("tests/{name}.rs"), str::to_owned))
        })
        .collect()
}

/// The files and directories `ci/generated.tsv`'s `text` names, each its
/// first column: a golden beneath one is its generator's, compared by it,
/// as a test's code generated and compiled in is read by no compare.
#[must_use]
pub fn generated(text: &str) -> Vec<String> {
    text.lines()
        .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
        .filter_map(|line| line.split('\t').next())
        .map(str::to_owned)
        .collect()
}

/// Whether `golden` is one of `places` or beneath one that is a directory.
#[must_use]
pub fn is_generated(golden: &str, places: &[String]) -> bool {
    places.iter().any(|place| {
        golden == place || (place.ends_with('/') && golden.starts_with(place.as_str()))
    })
}

/// The registry of generated files, whose goldens their generators hold.
pub const GENERATED: &str = "ci/generated.tsv";

/// Every golden file of `tree` no row of the register names, no QEMU test
/// of its crate declares and no generator of `ci/generated.tsv` writes,
/// and every row whose golden is not one of the tree's.
fn unregistered(tree: &Tree) -> Vec<Finding> {
    let finding = |path: &str, line: usize, message: String| Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule: REGISTERED_ID,
        message,
    };
    let goldens: BTreeSet<&str> = tree
        .under(&["crates/"])
        .map(|(path, _)| path)
        .filter(|path| is_golden(path))
        .collect();
    let Some((_, text)) = tree.under(&[REGISTER]).next() else {
        return if goldens.is_empty() {
            Vec::new()
        } else {
            vec![finding(
                REGISTER,
                0,
                "the register of goldens is not in the tree: every golden file is a row of it, \
                 which a blessing run writes"
                    .to_owned(),
            )]
        };
    };
    let rows = registered(&String::from_utf8_lossy(text));
    let named: BTreeSet<&str> = rows.iter().map(|(_, golden, _)| golden.as_str()).collect();
    let sources: Vec<(&str, &[u8])> = tree
        .under(&["crates/"])
        .filter(|(path, _)| {
            (path.contains("/tests/") && is_rust(path)) || path.ends_with("/Cargo.toml")
        })
        .collect();
    let booted = declared_by_qemu(&sources);
    let written = tree
        .under(&[GENERATED])
        .next()
        .map_or_else(Vec::new, |(_, bytes)| {
            generated(&String::from_utf8_lossy(bytes))
        });
    let held = |golden: &str| {
        is_generated(golden, &written)
            || booted.iter().any(|(directory, places)| {
                golden.starts_with(directory.as_str()) && held_by_declaration(golden, places)
            })
    };
    let mut findings: Vec<Finding> = goldens
        .iter()
        .filter(|golden| !named.contains(**golden) && !held(golden))
        .map(|golden| {
            finding(
                golden,
                0,
                "a golden no blessing run saw a test read, no QEMU test of its crate declares \
                 and no generator of ci/generated.tsv writes: the test that holds an output to \
                 it writes its row when blessed, `cargo xtask build golden --package PACKAGE \
                 --test TEST`; one no test reads goes, `cargo xtask build golden --package \
                 PACKAGE` takes it away"
                    .to_owned(),
            )
        })
        .collect();
    findings.extend(
        rows.iter()
            .filter(|(_, golden, _)| !goldens.contains(golden.as_str()))
            .map(|(line, golden, _)| {
                finding(
                    REGISTER,
                    *line,
                    format!(
                        "{golden} is no golden file of the tree: its row goes with it, as a \
                         blessing run writes the register"
                    ),
                )
            }),
    );
    findings
}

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
        if !WORDS.iter().any(|word| syntax::holds(bytes, word)) {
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
    paragraph: "\u{a7}5d rule 32 blessing",
    holds: "a golden file is compared and written by atomos_testkit::golden alone: the variable \
            ATOMOS_BLESS is read by it alone, a mode named by the harnesses alone, and no golden \
            file read is compared outside them",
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
    reads: Reads::Rust,
    check,
    breakers: &[
        Case {
            name: "a test that blesses a golden of its own by the mode",
            files: &[(
                "crates/atomos-alpha/tests/golden.rs",
                "fn held(path: &Path, made: &str) {\n    \
                 if atomos_testkit::golden::Mode::asked().blesses() {\n        \
                 std::fs::write(path, made).expect(\"written\");\n    }\n}",
            )],
            links: &[],
        },
        Case {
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
        },
        Case {
            name: "a file that does not parse and asks the mode",
            files: &[(
                "crates/atomos-alpha/tests/broken.rs",
                "fn f( { Mode::asked() }",
            )],
            links: &[],
        },
        Case {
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
        },
        Case {
            name: "the function underneath called with a mode a test is handed, in a file that \
                   names no mode's word",
            files: &[(
                "crates/atomos-alpha/tests/judged.rs",
                "fn f(m: atomos_testkit::golden::Mode) { golden::compared(m, p, b, |_| None); }",
            )],
            links: &[],
        },
        Case {
            name: "a golden included as text, compared in an assertion, and so within a call",
            files: &[(
                "crates/atomos-alpha/tests/strings.rs",
                "fn f() { assert_eq!(made(), include_str!(\"golden/case.txt\")); }\n\
                 fn g() { assert_eq!(made(), String::from(include_str!(\"golden/case.txt\"))); }",
            )],
            links: &[],
        },
        Case {
            name: "a golden included as bytes, compared by ==",
            files: &[(
                "crates/atomos-alpha/tests/bytes.rs",
                "fn f() -> bool { made() == include_bytes!(\"golden/case.bin\") }",
            )],
            links: &[],
        },
        Case {
            name: "a golden read as text, compared in an assertion's condition",
            files: &[(
                "crates/atomos-alpha/tests/text.rs",
                "fn f() { assert!(std::fs::read_to_string(\"tests/golden/case.txt\").unwrap() == \
                 made()); }",
            )],
            links: &[],
        },
        Case {
            name: "a golden read as bytes by a path made of the package's, compared by != in a \
                   property test's body",
            files: &[(
                "crates/atomos-alpha/tests/read.rs",
                "cases! {\n    fn f(x in 0..1u8) { assert_ne!(fs::read(concat!(env!(\
                 \"CARGO_MANIFEST_DIR\"), \"/tests/golden/case.bin\")).unwrap(), made(x)); }\n}\n\
                 fn g() -> bool { std::fs::read(\"tests/golden/case.bin\").ok() != Some(made(0)) }",
            )],
            links: &[],
        },
    ],
    passers: &[Case {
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
    }],
};

/// The rule that every golden file is a test's.
pub(crate) const REGISTERED: Rule = Rule {
    id: REGISTERED_ID,
    paragraph: "\u{a7}5d rule 32 blessing",
    holds: "every golden file of the crates is a row of ci/goldens.tsv, which a blessing run \
            writes for the test it saw read it, and every row's golden is there",
    // It holds two declarations of one set equal: the goldens the tree
    // holds and the register's rows.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: &["crates/", REGISTER, GENERATED],
    // A QEMU test's root file is read for its gate by its syntax tree.
    reads: Reads::Rust,
    check: unregistered,
    breakers: &[
        Case {
            name: "a golden no row names",
            files: &[
                (REGISTER, "# kind: data\n# columns:\tgolden\ttest\n"),
                ("crates/atomos-alpha/tests/golden/case/out.txt", "out\n"),
            ],
            links: &[],
        },
        Case {
            name: "a row whose golden is not there",
            files: &[(
                REGISTER,
                "# kind: data\n# columns:\tgolden\ttest\n\
                 crates/atomos-alpha/tests/golden/gone.txt\tatomos-alpha/test/a\n",
            )],
            links: &[],
        },
        Case {
            name: "goldens and no register",
            files: &[("crates/atomos-alpha/src/golden/case.txt", "out\n")],
            links: &[],
        },
    ],
    passers: &[Case {
        name: "every golden a row or a QEMU test's declared, every row a golden, beside files \
               named golden that are none and a README beside the goldens",
        files: &[
            (
                REGISTER,
                "# kind: data\n# columns:\tgolden\ttest\n\
                 crates/atomos-alpha/tests/golden/case/out.txt\tatomos-alpha/test/a\n",
            ),
            ("crates/atomos-alpha/tests/golden/case/out.txt", "out\n"),
            (
                "crates/atomos-alpha/tests/golden/README",
                "What the goldens are.\n",
            ),
            (
                "crates/atomos-alpha/tests/qemu.rs",
                "//! Booted.\n#![cfg(feature = \"qemu\")]\nmod shared;\n",
            ),
            (
                "crates/atomos-alpha/tests/shared/mod.rs",
                "//! Shared.\nconst SCREEN: &str = \"tests/golden/desktop/\";\n",
            ),
            (
                "crates/atomos-alpha/tests/golden/desktop/screen.ppm",
                "P3\n",
            ),
            (
                GENERATED,
                "# kind: data\ncrates/atomos-alpha/tests/golden/made/\tcargo xtask generate made\n",
            ),
            ("crates/atomos-alpha/tests/golden/made/code.rs", "// made\n"),
            (
                "crates/atomos-beta/Cargo.toml",
                "[package]\nname = \"atomos-beta\"\n\n[[test]]\nname = \"booted\"\n\
                 required-features = [\"qemu\"]\n",
            ),
            (
                "crates/atomos-beta/tests/booted.rs",
                "const S: &str = \"tests/golden/serial.tsv\";\n",
            ),
            ("crates/atomos-beta/tests/golden/serial.tsv", "a\n"),
            ("crates/atomos-alpha/tests/golden.rs", "// the test\n"),
            ("crates/golden/README.md", "# A crate\n"),
            ("docs/golden/out.txt", "out\n"),
        ],
        links: &[],
    }],
};

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::{
        REGISTER, REGISTERED, RULE, declared, declared_by_qemu, held_by_declaration, is_golden,
        modules_and_unread, modules_of, register, registered,
    };

    /// Verifies: REQ-CI-797. Technique: fault-injection. Oracle: specification.
    #[test]
    fn what_it_finds_says_where_and_why() {
        let found = (RULE.check)(&RULE.breakers[0].tree());
        assert_eq!(
            found.iter().map(ToString::to_string).collect::<Vec<_>>(),
            [
                "crates/atomos-alpha/tests/golden.rs:2:8: a golden compared or written past the \
                 one compare-or-bless: a test holds its output by \
                 atomos_testkit::golden::held or held_by, which alone read ATOMOS_BLESS, \
                 compare and say what differs, and only the harnesses name a mode or call \
                 golden::compared (C-GOLDEN-1, \u{a7}5d rule 32 blessing)"
            ]
        );
    }

    /// Verifies: REQ-CI-797. Technique: partition. Oracle: specification.
    #[test]
    fn each_reading_and_asking_of_a_breaker_is_found_at_its_place() {
        let at = |index: usize| {
            (RULE.check)(&RULE.breakers[index].tree())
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

    /// Verifies: REQ-CI-6260. Technique: partition over a path's place --
    /// beneath a directory named `golden` of a crate, a file so named, a
    /// crate so named, outside the crates. Oracle: specification.
    #[test]
    fn a_golden_is_a_file_of_a_crate_beneath_a_directory_named_golden() {
        for golden in [
            "crates/a/tests/golden/case/out.txt",
            "crates/a/tests/golden/out.png",
            "crates/a/src/x/golden/t.txt",
        ] {
            assert!(is_golden(golden), "{golden}");
        }
        for none in [
            "crates/a/tests/golden.rs",
            "crates/golden/README.md",
            "crates/a/tests/goldens/x.txt",
            "docs/golden/x.txt",
            "crates/a/tests/golden",
            "crates/a/tests/golden/machine/README",
            "crates/a/tests/golden/README.md",
        ] {
            assert!(!is_golden(none), "{none}");
        }
    }

    /// Verifies: REQ-CI-6260. Technique: partition over a golden's path
    /// against a place declared -- the file itself, a longer name, beneath
    /// a directory with and without its slash, a name that only begins
    /// alike, another file, the empty place. Oracle: specification.
    #[test]
    fn a_qemu_test_holds_the_goldens_beneath_the_places_its_source_declares() {
        let places = BTreeSet::from(["pictures/".to_owned(), "boot.txt".to_owned()]);
        for (golden, held) in [
            ("crates/a/tests/golden/boot.txt", true),
            ("crates/a/tests/golden/boot.txt.old", false),
            ("crates/a/tests/golden/pictures/desk.png", true),
            ("crates/a/tests/golden/picturesque.png", false),
            ("crates/a/tests/golden/other.txt", false),
        ] {
            assert_eq!(held_by_declaration(golden, &places), held, "{golden}");
        }
        // A directory named without its slash holds what is beneath it,
        // and the empty place every golden.
        let directory = BTreeSet::from(["pictures".to_owned()]);
        assert!(held_by_declaration(
            "crates/a/tests/golden/pictures/desk.png",
            &directory
        ));
        let every = BTreeSet::from([String::new()]);
        assert!(held_by_declaration(
            "crates/a/tests/golden/other.txt",
            &every
        ));
    }

    /// Verifies: REQ-CI-6260. Technique: partition over a crate's test
    /// roots -- one gated on QEMU by its file, one by its manifest in a
    /// directory of its own, one not gated -- and the files of the crate:
    /// a module the QEMU test takes in, one only another test takes in, a
    /// file of another crate and of the library, a module that does not
    /// lex, a manifest that is no TOML and a file outside the crates.
    /// Oracle: specification.
    #[test]
    fn a_qemu_test_declares_what_it_and_the_modules_it_takes_in_name() {
        let files: [(&str, &[u8]); 12] = [
            ("crates/a/tests/qemu.rs", b"#![cfg(feature = \"qemu\")]\nmod common;\n"),
            ("crates/a/tests/common/mod.rs", b"const S: &str = \"tests/golden/screen/\";\n"),
            ("crates/a/tests/plain.rs", b"mod other;\nconst P: &str = \"tests/golden/p.txt\";\n"),
            ("crates/a/tests/other.rs", b"const O: &str = \"tests/golden/o.txt\";\n"),
            ("crates/b/tests/plain.rs", b"const Q: &str = \"tests/golden/q.txt\";\n"),
            ("crates/a/src/lib.rs", b"const L: &str = \"tests/golden/l.txt\";\n"),
            (
                "crates/c/Cargo.toml",
                b"[package]\nname = \"c\"\n\n[[test]]\nname = \"booted\"\nrequired-features = [\"qemu\"]\n",
            ),
            ("crates/c/tests/booted/main.rs", b"const B: &str = \"tests/golden/serial.tsv\";\n"),
            // A module that does not lex holds every golden (fail closed).
            ("crates/d/tests/qemu.rs", b"#![cfg(feature = \"qemu\")]\nmod broken;\n"),
            ("crates/d/tests/broken.rs", b"const OPEN: &str = \"\n"),
            // A manifest that is no TOML names no test; a file outside the
            // crates, none.
            ("crates/e/Cargo.toml", b"[[test"),
            ("Cargo.toml", b"[workspace]\n"),
        ];
        assert_eq!(
            declared_by_qemu(&files),
            BTreeMap::from([
                (
                    "crates/a/".to_owned(),
                    BTreeSet::from(["screen/".to_owned()])
                ),
                (
                    "crates/c/".to_owned(),
                    BTreeSet::from(["serial.tsv".to_owned()])
                ),
                ("crates/d/".to_owned(), BTreeSet::from([String::new()])),
            ])
        );
    }

    /// Verifies: REQ-CI-6260. Technique: partition over how a module is
    /// taken in -- beside a crate root, `<name>/mod.rs`, beneath a file that
    /// is no `mod.rs`, by `#[path]` with `..` and `.`, inside an inline
    /// module, one file taken in twice, a root named by its whole path --
    /// and a module whose file is not there, said as not read with a root
    /// that is not there, one that does not lex and a `mod` naming
    /// nothing. Oracle: the compiler's rules of module files (the Rust
    /// reference, "Modules").
    #[test]
    fn a_root_takes_in_the_files_its_modules_name_as_the_compiler_finds_them() {
        let files: BTreeMap<&str, &str> = BTreeMap::from([
            (
                "t/qemu.rs",
                "mod a;\nmod b;\n#[path = \"../shared/./c.rs\"]\nmod c;\nmod gone;\n\
                 mod d { mod e; }\n#[path = \"b/mod.rs\"]\nmod again;\nmod broken;\nmod\n",
            ),
            ("t/broken.rs", "const OPEN: &str = \"\n"),
            ("t/a.rs", "mod inner;\n"),
            ("t/a/inner.rs", "// beneath a.rs\n"),
            ("t/b/mod.rs", "mod beside;\n"),
            ("t/b/beside.rs", "// beside mod.rs\n"),
            ("shared/c.rs", "// by its path\n"),
            ("t/d/e.rs", "// in an inline module\n"),
            ("t/unused.rs", "// taken in by none\n"),
        ]);
        let read = |path: &str| files.get(path).map(|text| text.as_bytes().to_vec());
        assert_eq!(
            modules_of("t/qemu.rs", &read),
            [
                "shared/c.rs",
                "t/a.rs",
                "t/a/inner.rs",
                "t/b/beside.rs",
                "t/broken.rs",
                "t/b/mod.rs",
                "t/d/e.rs",
                "t/qemu.rs",
            ]
            .map(str::to_owned)
            .into_iter()
            .collect::<BTreeSet<_>>()
        );
        // A root named by its whole path takes in its modules by theirs.
        let whole = |path: &str| match path {
            "/r/q.rs" => Some(b"#[path = \"p.rs\"]\nmod p;\n".to_vec()),
            "/r/p.rs" => Some(b"mod gone;\n".to_vec()),
            _ => None,
        };
        assert_eq!(
            modules_of("/r/q.rs", &whole),
            BTreeSet::from(["/r/p.rs".to_owned(), "/r/q.rs".to_owned()])
        );
        // The files a walk took in and could not read are said beside, a
        // missing root among them.
        let unread = |root: &str, read: &dyn Fn(&str) -> Option<Vec<u8>>| {
            modules_and_unread(root, read)
                .1
                .into_iter()
                .collect::<Vec<_>>()
        };
        assert_eq!(unread("t/qemu.rs", &read), ["t/gone/mod.rs"]);
        // A file a `#[path]` takes in is a `mod.rs`: its module is beside.
        assert_eq!(unread("/r/q.rs", &whole), ["/r/gone/mod.rs"]);
        assert_eq!(unread("t/none.rs", &read), ["t/none.rs"]);
    }

    /// Verifies: REQ-CI-6260. Technique: partition over how a source names
    /// a golden's place -- a whole path, a directory, a format's field, a
    /// directory joined by its name, a raw string, a quote in a character
    /// or a comment -- and a source that does not lex. Oracle:
    /// specification.
    #[test]
    fn a_source_declares_the_places_its_strings_name_beneath_golden() {
        let source = r##"
            // A quote in a comment: " is no string's start.
            const QUOTE: char = '"';
            const SHOWN: &str = "tests/golden/boot.txt";
            const PICTURES: &str = r#"tests/golden/desktop/"#;
            fn case(name: &str) -> String { format!("tests/golden/cases/{name}.txt") }
            fn other() -> &'static str { "no place" }
        "##;
        assert_eq!(
            declared(source),
            Some(BTreeSet::from(
                ["boot.txt", "desktop/", "cases/"].map(str::to_owned)
            ))
        );
        assert_eq!(
            declared(r#"fn at() { root.join("golden").join(name) }"#),
            Some(BTreeSet::from([String::new()]))
        );
        assert_eq!(
            declared(r#"fn at() { format!("golden/{case}") }"#),
            Some(BTreeSet::from([String::new()]))
        );
        assert_eq!(
            declared(r#"fn at() { format!("golden/a/b-{case}.txt") }"#),
            Some(BTreeSet::from(["a/".to_owned()]))
        );
        assert_eq!(declared("fn unclosed() { \"golden/"), None);
    }

    /// Verifies: REQ-CI-6261. Technique: partition over what a run of one
    /// target does with its rows -- drops them, keeps them. Oracle:
    /// specification (REQ-CI-6261 as it reads, interdiff 10's finding 1):
    /// the register's head, which a lane follows to drop rows, says each
    /// condition of the run that drops them, a golden read among them, and
    /// that any other run keeps them and names each, with why.
    #[test]
    fn the_register_s_head_says_which_run_of_a_target_drops_its_rows_and_which_keeps_them() {
        let head = super::HEAD
            .lines()
            .map(|line| line.trim_start_matches('#').trim())
            .collect::<Vec<_>>()
            .join(" ");
        for said in [
            "a run of every test of one target at the release's tier that passed, skipped none \
             and read a golden drops that target's rows of goldens it no longer read",
            "any other run of one target keeps them and names each, with why",
        ] {
            assert!(head.contains(said), "{said}: {head}");
        }
    }

    /// Verifies: REQ-CI-6260. Technique: round trip, and partition over a
    /// text that is no register. Oracle: the lists' reader, C-LISTS-1's.
    #[test]
    fn the_register_written_reads_as_its_rows() {
        let rows: BTreeMap<String, String> = [
            ("crates/b/tests/golden/y.txt", "b/lib/b"),
            ("crates/a/tests/golden/x.txt", "a/test/x"),
        ]
        .into_iter()
        .map(|(golden, test)| (golden.to_owned(), test.to_owned()))
        .collect();
        let text = register(&rows);
        assert!(
            text.contains("# kind: data\n# columns:\tgolden\ttest\n"),
            "{text}"
        );
        let read = registered(&text);
        assert_eq!(
            read.iter()
                .map(|(_, golden, test)| (golden.as_str(), test.as_str()))
                .collect::<Vec<_>>(),
            [
                ("crates/a/tests/golden/x.txt", "a/test/x"),
                ("crates/b/tests/golden/y.txt", "b/lib/b"),
            ],
            "in the order of the goldens"
        );
        assert_eq!(registered(&register(&BTreeMap::new())), Vec::new());
        // A text declaring no list, and a row of other columns, are no
        // rows of the register (C-LISTS-1's findings).
        assert_eq!(
            registered("crates/a/tests/golden/x.txt\ta/test/x\n"),
            Vec::new()
        );
        assert_eq!(
            registered(
                "# kind: data\n# columns:\tgolden\ttest\tmore\n\
                 crates/a/tests/golden/x.txt\ta/test/x\tmore\n"
            ),
            Vec::new()
        );
    }

    /// Verifies: REQ-CI-6260. Technique: fault-injection, one breaker a
    /// case. Oracle: specification.
    #[test]
    fn a_golden_without_its_row_and_a_row_without_its_golden_are_said_at_their_place() {
        let said = |case: usize| -> Vec<String> {
            (REGISTERED.check)(&REGISTERED.breakers[case].tree())
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        assert_eq!(
            said(0),
            [
                "crates/atomos-alpha/tests/golden/case/out.txt:0:0: a golden no blessing run saw a \
                 test read, no QEMU test of its crate declares and no generator of \
                 ci/generated.tsv writes: the test that holds an output to it writes its row when \
                 blessed, `cargo xtask build golden --package PACKAGE --test TEST`; one no test \
                 reads goes, `cargo xtask build golden --package PACKAGE` takes it away \
                 (C-GOLDEN-2, \u{a7}5d rule 32 blessing)"
            ]
        );
        assert_eq!(
            said(1),
            [format!(
                "{REGISTER}:3:0: crates/atomos-alpha/tests/golden/gone.txt is no golden file of the \
                 tree: its row goes with it, as a blessing run writes the register (C-GOLDEN-2, \
                 \u{a7}5d rule 32 blessing)"
            )]
        );
        assert_eq!(said(2).len(), 1, "{:?}", said(2));
        assert!(said(2)[0].contains("the register of goldens is not in the tree"));
    }
}
