// SPDX-License-Identifier: Apache-2.0

//! The tests of the targets that run without libtest's harness: a
//! `[[test]]` of a member's manifest with `harness = false`, its root its
//! `path` or, as cargo finds it, `tests/<name>.rs` or
//! `tests/<name>/main.rs`.
//!
//! A target's files are its root and every file a `mod <name>;` of them
//! reaches, as rustc resolves it: by its `#[path = ".."]`, from the
//! directory of the file that declares it; else `<name>.rs` or
//! `<name>/mod.rs` in the directory of the declaring file's own modules --
//! a root's or a `mod.rs`'s directory, another file's directory and stem --
//! each inline module a directory deeper.
//!
//! A test is what a file of the target registers, named by its string:
//! `Trial::test("<name>", <runner>)`, `Test::new("<name>", <runner>)`,
//! `Test { name: "<name>", body: <runner>, .. }`, a call `<wrapper>("<name>",
//! <runner>)` of a function of the target or of a crate's library that
//! hands its first parameter to one of the first two, or a row `("<name>",
//! <runner>)` of a table -- a constant's, a static's or a binding's array
//! whose type, or one of whose rows, names its runners function pointers,
//! `fn(..)` or a name the target gives that type. A file is read once
//! however often it is declared. Its trace is the documentation of the
//! function the runner names by its path: from `crate`, `self` or `super`,
//! the function of that name in that one module; else the function of that
//! name in the module the path's leading segments end in, or, for a bare
//! name, in the registering module, else the one function of that name in
//! the target. A runner that is a closure, or a path no one function
//! answers, has no documentation to carry its trace. A registration whose
//! name is no string literal is a finding, since the suite cannot name its
//! test -- unless the name is handed on: in the body of a wrapper, whose
//! caller names the test, or of a function that names a table, whose rows
//! do. A target whose root the tree does not hold is a finding; one whose
//! files register none is one test, its `main`, named as the target is.

use std::collections::{BTreeMap, BTreeSet};

use proc_macro2::{Delimiter, TokenStream, TokenTree};

use super::suite::{Said, Test, attributed, streams};
use crate::manifests::toml_of;
use crate::syntax::{is_punct, is_rust, lexed, place, string_value, unraw};
use crate::testing::function_at;
use crate::unsafety::is_separator;
use crate::{Finding, Tree};

/// Where the crates are.
const CRATES: &str = super::suite::CRATES;

/// A test target that runs without libtest's harness.
struct Target {
    /// Its name.
    name: String,
    /// Its root's file, from the root of the tree.
    root: String,
    /// The manifest that declares it.
    manifest: String,
}

/// The `harness = false` test targets of every member of `tree`: a
/// manifest directly in a directory of `crates/`. A manifest that is no
/// TOML is the manifests' rules' finding, and holds none here.
fn targets(tree: &Tree, rule: &'static str) -> Vec<Target> {
    let mut targets = Vec::new();
    for (manifest, _) in tree.under(&[CRATES]) {
        let Some(member) = manifest
            .strip_prefix(CRATES)
            .and_then(|rest| rest.strip_suffix("/Cargo.toml"))
            .filter(|member| !member.contains('/'))
        else {
            continue;
        };
        let Ok(table) = toml_of(tree, manifest, rule) else {
            continue;
        };
        let declared = table
            .get("test")
            .and_then(toml::Value::as_array)
            .map_or(&[][..], Vec::as_slice);
        for test in declared {
            let unharnessed = test.get("harness").and_then(toml::Value::as_bool) == Some(false);
            let Some(name) = test.get("name").and_then(toml::Value::as_str) else {
                continue;
            };
            if !unharnessed {
                continue;
            }
            let directory = format!("{CRATES}{member}/");
            let own = format!("{directory}tests/{name}.rs");
            let root = test
                .get("path")
                .and_then(toml::Value::as_str)
                .map(|path| format!("{directory}{path}"))
                .or_else(|| tree.holds(&own).then(|| own.clone()))
                .unwrap_or_else(|| format!("{directory}tests/{name}/main.rs"));
            targets.push(Target {
                name: name.to_owned(),
                root: normal(&root),
                manifest: manifest.to_owned(),
            });
        }
    }
    targets
}

/// A file of a target, read.
struct Module {
    /// Its path, from the root of the tree.
    path: String,
    /// Its module path from the target's root.
    modules: Vec<String>,
    /// Its tokens.
    tokens: TokenStream,
}

/// `path` with its `.` segments left out and each `..` taking the segment
/// before it.
fn normal(path: &str) -> String {
    let mut segments: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "." => {}
            ".." => {
                segments.pop();
            }
            _ => segments.push(segment),
        }
    }
    segments.join("/")
}

/// The directory a path's file is in, with its `/`.
fn directory(path: &str) -> &str {
    path.rfind('/').map_or("", |at| &path[..=at])
}

/// Every file of the target whose root is `root`, read: the root, and each
/// file its `mod` declarations reach that the tree holds and the lexer
/// reads -- one it refuses is under the crates, whose every file the
/// libtests' pass reads and says.
fn modules(tree: &Tree, root: &str, rule: &'static str) -> Vec<Module> {
    let mut read = Vec::new();
    let mut seen = BTreeSet::new();
    let mut open = vec![(root.to_owned(), Vec::new(), true)];
    while let Some((path, modules, owns_directory)) = open.pop() {
        // A file is one module once: rustc refuses one reached twice.
        let path = normal(&path);
        if !seen.insert(path.clone()) {
            continue;
        }
        let Some(bytes) = tree.file(&path) else {
            continue;
        };
        let Ok((_, tokens)) = lexed(&path, bytes, rule) else {
            continue;
        };
        // The directory of this file's modules.
        let here = directory(&path).to_owned();
        let below = if owns_directory {
            here.clone()
        } else {
            format!("{here}{}/", path[here.len()..].trim_end_matches(".rs"))
        };
        for (stream, inline) in streams(tokens.clone()) {
            for (name, written) in declared(&stream) {
                let nested = inline.join("/");
                let nested = if nested.is_empty() {
                    String::new()
                } else {
                    format!("{nested}/")
                };
                let mut child = modules.clone();
                child.extend(inline.iter().cloned());
                child.push(name.clone());
                match written {
                    // A file a `#[path]` names owns its directory, as a
                    // `mod.rs` does.
                    Some(written) if inline.is_empty() => {
                        open.push((format!("{here}{written}"), child, true));
                    }
                    Some(written) => {
                        open.push((format!("{below}{nested}{written}"), child, true));
                    }
                    None => {
                        let file = format!("{below}{nested}{name}.rs");
                        if tree.holds(&file) {
                            open.push((file, child, false));
                        } else {
                            open.push((format!("{below}{nested}{name}/mod.rs"), child, true));
                        }
                    }
                }
            }
        }
        read.push(Module {
            path,
            modules,
            tokens,
        });
    }
    read
}

/// The modules `stream` declares by a file of their own, `mod <name>;`,
/// each with the path its `#[path = ".."]` writes, where it has one.
fn declared(stream: &[TokenTree]) -> Vec<(String, Option<String>)> {
    let mut found = Vec::new();
    for (at, token) in stream.iter().enumerate() {
        let (TokenTree::Ident(keyword), Some(TokenTree::Ident(name))) = (token, stream.get(at + 1))
        else {
            continue;
        };
        if keyword != "mod" || !is_punct(stream.get(at + 2), ';') {
            continue;
        }
        // Back over a visibility, then over the outer attributes before it.
        let mut before = at;
        if before > 0
            && matches!(&stream[before - 1], TokenTree::Group(group) if group.delimiter() == Delimiter::Parenthesis)
        {
            before -= 1;
        }
        if before > 0 && matches!(&stream[before - 1], TokenTree::Ident(word) if word == "pub") {
            before -= 1;
        }
        let mut written = None;
        while before >= 2
            && is_punct(stream.get(before - 2), '#')
            && let TokenTree::Group(group) = &stream[before - 1]
        {
            let body: Vec<TokenTree> = group.stream().into_iter().collect();
            if let [TokenTree::Ident(key), equals, value] = body.as_slice()
                && key == "path"
                && is_punct(Some(equals), '=')
            {
                written = string_value(value);
            }
            before -= 2;
        }
        found.push((unraw(name), written));
    }
    found
}

/// A function of a target: its module path and what its documentation
/// says.
struct Function {
    /// The module it is defined in.
    modules: Vec<String>,
    /// What its documentation says.
    said: Said,
}

/// Every function `stream`, of the module `modules`, defines, put in
/// `functions` by its name.
fn documented(
    stream: &[TokenTree],
    modules: &[String],
    functions: &mut BTreeMap<String, Vec<Function>>,
) {
    let mut at = 0;
    while at < stream.len() {
        let end = attributed(stream, at).map_or(at, |(end, _)| end);
        let Some(name) = function_at(stream, at) else {
            at = end.max(at + 1);
            continue;
        };
        functions.entry(unraw(&name)).or_default().push(Function {
            modules: modules.to_vec(),
            said: Said::of_tokens(&stream[at..end], false),
        });
        // Past the function's name, so that its `fn` is not read again
        // as a function without its attributes.
        at = stream[end..]
            .iter()
            .position(|token| matches!(token, TokenTree::Ident(word) if *word == name))
            .map_or(end + 1, |name_at| end + name_at + 1);
    }
}

/// A test's entry as a registration writes it: its name's tokens and its
/// runner's.
type Entry = (Vec<TokenTree>, Vec<TokenTree>);

/// A test a file of a target registers.
struct Registered {
    /// Its name, as the string says it.
    name: String,
    /// The place of the string.
    place: (usize, usize),
    /// The segments of the path the runner is, where it is one.
    runner: Option<Vec<String>>,
}

/// The parts of the tokens within a group, `tokens`, separated by commas,
/// a trailing comma beginning none.
fn arguments(tokens: TokenStream) -> Vec<Vec<TokenTree>> {
    let mut parts = Vec::new();
    let mut part = Vec::new();
    for token in tokens {
        if is_punct(Some(&token), ',') {
            parts.push(std::mem::take(&mut part));
        } else {
            part.push(token);
        }
    }
    // A trailing comma ends the list, and begins no part.
    if !part.is_empty() || parts.is_empty() {
        parts.push(part);
    }
    parts
}

/// The segments of `tokens` where they are a path alone: words joined by
/// `::`, a leading `::` allowed, and a cast after it, `as fn()`, read past.
fn path(tokens: &[TokenTree]) -> Option<Vec<String>> {
    let tokens = tokens
        .iter()
        .position(|token| matches!(token, TokenTree::Ident(word) if word == "as"))
        .map_or(tokens, |cast| &tokens[..cast]);
    let mut at = usize::from(is_separator(tokens, 0)) * 2;
    let mut segments = Vec::new();
    loop {
        let Some(TokenTree::Ident(word)) = tokens.get(at) else {
            return None;
        };
        segments.push(unraw(word));
        at += 1;
        if at == tokens.len() {
            return Some(segments);
        }
        if !is_separator(tokens, at) {
            return None;
        }
        at += 2;
    }
}

/// The registration whose arguments are `name` and `runner`, where `name`
/// is a string literal; else the place where a name was looked for.
fn registered(name: &[TokenTree], runner: &[TokenTree]) -> Result<Registered, (usize, usize)> {
    match name {
        [literal] => string_value(literal)
            .map(|name| Registered {
                name,
                place: place(literal.span()),
                runner: path(runner),
            })
            .ok_or_else(|| place(literal.span())),
        [first, ..] => Err(place(first.span())),
        [] => Err(runner.first().map_or((0, 0), |token| place(token.span()))),
    }
}

/// The functions `stream` defines that register a test by the name they
/// are handed: a function whose first parameter is the name a
/// `Trial::test(..)` or `Test::new(..)` of its body is given -- `fn
/// test(name: &'static str, body: fn()) -> Test { Test::new(name, body) }`.
fn wrappers(stream: &[TokenTree]) -> Vec<String> {
    let mut found = Vec::new();
    for at in 0..stream.len() {
        let (Some(TokenTree::Ident(keyword)), Some(TokenTree::Ident(name))) =
            (stream.get(at), stream.get(at + 1))
        else {
            continue;
        };
        if keyword != "fn" {
            continue;
        }
        let Some(TokenTree::Group(parameters)) = stream.get(at + 2) else {
            continue;
        };
        let Some(TokenTree::Ident(first)) = parameters.stream().into_iter().next() else {
            continue;
        };
        // Its body, before the `;` that ends a declaration without one.
        let Some(body) = stream[at + 2..]
            .iter()
            .take_while(|token| !is_punct(Some(token), ';'))
            .find_map(|token| match token {
                TokenTree::Group(group) if group.delimiter() == Delimiter::Brace => Some(group),
                _ => None,
            })
        else {
            continue;
        };
        let forwards = streams(body.stream()).iter().any(|(tokens, _)| {
            constructions(tokens).iter().any(
                |(name, _)| matches!(name.as_slice(), [TokenTree::Ident(word)] if *word == first),
            )
        });
        if forwards {
            found.push(unraw(name));
        }
    }
    found
}

/// The arguments of every `Trial::test(..)` and `Test::new(..)` of
/// `stream`: its name's tokens and its runner's.
fn constructions(stream: &[TokenTree]) -> Vec<Entry> {
    let mut found = Vec::new();
    for (at, token) in stream.iter().enumerate() {
        let TokenTree::Ident(word) = token else {
            continue;
        };
        if (word == "Trial" || word == "Test")
            && is_separator(stream, at + 1)
            && let (Some(TokenTree::Ident(made)), Some(TokenTree::Group(called))) =
                (stream.get(at + 3), stream.get(at + 4))
            && ((word == "Trial" && made == "test") || (word == "Test" && made == "new"))
            && called.delimiter() == Delimiter::Parenthesis
        {
            let mut parts = arguments(called.stream()).into_iter();
            found.push((
                parts.next().unwrap_or_default(),
                parts.next().unwrap_or_default(),
            ));
        }
    }
    found
}

/// The tests `stream` registers, given the functions that register a test
/// by the name they are handed, `wrappers`, and the target's names of a
/// function pointer's type, `aliases`; and the place of each
/// `Trial::test(..)` or `Test::new(..)` whose name is no string literal.
fn registrations(
    stream: &[TokenTree],
    wrappers: &BTreeSet<String>,
    aliases: &BTreeSet<String>,
) -> Vec<Result<Registered, (usize, usize)>> {
    let mut found: Vec<Result<Registered, (usize, usize)>> = constructions(stream)
        .iter()
        .map(|(name, runner)| registered(name, runner))
        .collect();
    for (at, token) in stream.iter().enumerate() {
        let TokenTree::Ident(word) = token else {
            continue;
        };
        let before = |back: usize| at.checked_sub(back).and_then(|before| stream.get(before));
        // A call, not the wrapper's definition, a method's call or a
        // construction counted above.
        if wrappers.contains(&unraw(word))
            && !matches!(before(1), Some(TokenTree::Ident(keyword)) if keyword == "fn")
            && !is_punct(before(1), '.')
            && (at < 2
                || !is_separator(stream, at - 2)
                || !matches!(before(3), Some(TokenTree::Ident(made)) if made == "Trial" || made == "Test"))
            && let Some(TokenTree::Group(called)) = stream.get(at + 1)
            && called.delimiter() == Delimiter::Parenthesis
            && let [name, runner, ..] = arguments(called.stream()).as_slice()
        {
            found.push(registered(name, runner));
        }
        if word == "Test"
            && let Some(TokenTree::Group(fields)) = stream.get(at + 1)
            && fields.delimiter() == Delimiter::Brace
        {
            let fields = arguments(fields.stream());
            let field = |wanted: &str| {
                fields.iter().find_map(|field| match field.as_slice() {
                    [TokenTree::Ident(key), colon, value @ ..]
                        if key == wanted && is_punct(Some(colon), ':') =>
                    {
                        Some(value.to_vec())
                    }
                    _ => None,
                })
            };
            if let Some(named) = field("name") {
                found.push(registered(&named, &field("body").unwrap_or_default()));
            }
        }
        if let Some((_, rows)) = table_at(stream, at, aliases) {
            found.extend(rows.iter().map(|(name, runner)| registered(name, runner)));
        }
    }
    found
}

/// The table of tests whose item or binding begins at `at` of `stream`:
/// its name and its rows `("name", runner)` -- an array a constant, a
/// static or a binding holds whose type, or one of whose rows, names its
/// runners function pointers, among them the target's `aliases`; not a
/// lifetime's `'static`, a `const fn` or a generic's `const N`.
fn table_at(
    stream: &[TokenTree],
    at: usize,
    aliases: &BTreeSet<String>,
) -> Option<(String, Vec<Entry>)> {
    let Some(TokenTree::Ident(word)) = stream.get(at) else {
        return None;
    };
    let before = at.checked_sub(1).and_then(|before| stream.get(before));
    if !(word == "const" || word == "static" || word == "let")
        || matches!(before, Some(TokenTree::Punct(mark)) if "'<,*&".contains(mark.as_char()))
    {
        return None;
    }
    let mutable =
        usize::from(matches!(stream.get(at + 1), Some(TokenTree::Ident(word)) if word == "mut"));
    let Some(TokenTree::Ident(name)) = stream.get(at + 1 + mutable) else {
        return None;
    };
    if name == "fn"
        || !(is_punct(stream.get(at + 2 + mutable), ':')
            || is_punct(stream.get(at + 2 + mutable), '='))
    {
        return None;
    }
    let statement = stream[at..]
        .iter()
        .position(|token| is_punct(Some(token), ';'))
        .map_or(&stream[at..], |end| &stream[at..at + end]);
    let equals = statement
        .iter()
        .position(|token| is_punct(Some(token), '='))?;
    let value = statement[equals + 1..]
        .iter()
        .find_map(|token| match token {
            TokenTree::Group(group) if group.delimiter() == Delimiter::Bracket => {
                Some(group.stream())
            }
            _ => None,
        })?;
    // Each row a tuple of its own, an element of the array: a group after
    // a call's name is the call's arguments.
    let elements: Vec<TokenTree> = value.into_iter().collect();
    let rows: Vec<Entry> = elements
        .iter()
        .enumerate()
        .filter_map(|(index, row)| match row {
            TokenTree::Group(row)
                if row.delimiter() == Delimiter::Parenthesis
                    && index
                        .checked_sub(1)
                        .is_none_or(|before| is_punct(elements.get(before), ',')) =>
            {
                match <[Vec<TokenTree>; 2]>::try_from(arguments(row.stream())) {
                    Ok([name, runner]) if matches!(name.as_slice(), [TokenTree::Literal(_)]) => {
                        Some((name, runner))
                    }
                    _ => None,
                }
            }
            _ => None,
        })
        .collect();
    let typed = names_a_runner(&statement[..equals], aliases)
        || rows
            .iter()
            .any(|(_, runner)| names_a_runner(runner, aliases));
    typed.then(|| (unraw(name), rows))
}

/// The places of the registrations of `stream` whose names are no string
/// literals but are handed on: each in the body of a function among
/// `wrappers`, which registers the name its caller hands it, or of a
/// function that names a table among `tables` and so registers its rows'
/// names. The target's `aliases` read the tables of those bodies.
fn handed_on(
    stream: &[TokenTree],
    wrappers: &BTreeSet<String>,
    tables: &BTreeSet<String>,
    aliases: &BTreeSet<String>,
) -> BTreeSet<(usize, usize)> {
    let mut places = BTreeSet::new();
    for at in 0..stream.len() {
        let (Some(TokenTree::Ident(keyword)), Some(TokenTree::Ident(name))) =
            (stream.get(at), stream.get(at + 1))
        else {
            continue;
        };
        if keyword != "fn" {
            continue;
        }
        let Some(body) = stream[at + 2..]
            .iter()
            .take_while(|token| !is_punct(Some(token), ';'))
            .find_map(|token| match token {
                TokenTree::Group(group) if group.delimiter() == Delimiter::Brace => Some(group),
                _ => None,
            })
        else {
            continue;
        };
        if !wrappers.contains(&unraw(name)) && !names_one(body.stream(), tables) {
            continue;
        }
        for (tokens, _) in streams(body.stream()) {
            for registration in registrations(&tokens, wrappers, aliases) {
                if let Err(place) = registration {
                    places.insert(place);
                }
            }
        }
    }
    places
}

/// Whether `tokens` name one of `names`, at any depth.
fn names_one(tokens: TokenStream, names: &BTreeSet<String>) -> bool {
    tokens.into_iter().any(|token| match token {
        TokenTree::Ident(word) => names.contains(&unraw(&word)),
        TokenTree::Group(group) => names_one(group.stream(), names),
        TokenTree::Punct(_) | TokenTree::Literal(_) => false,
    })
}

/// Whether `tokens` name a function pointer, at any depth: `fn(..)`, or a
/// name the target gives one, among `aliases`.
fn names_a_runner(tokens: &[TokenTree], aliases: &BTreeSet<String>) -> bool {
    tokens.iter().enumerate().any(|(at, token)| match token {
        TokenTree::Ident(word) => {
            (word == "fn"
                && matches!(tokens.get(at + 1), Some(TokenTree::Group(parameters))
                    if parameters.delimiter() == Delimiter::Parenthesis))
                || aliases.contains(&unraw(word))
        }
        TokenTree::Group(group) => {
            names_a_runner(&group.stream().into_iter().collect::<Vec<_>>(), aliases)
        }
        TokenTree::Punct(_) | TokenTree::Literal(_) => false,
    })
}

/// The names `stream` gives a function pointer's type, `type <name> =
/// fn(..)`.
fn aliases(stream: &[TokenTree]) -> Vec<String> {
    stream
        .windows(4)
        .filter_map(|window| match window {
            [
                TokenTree::Ident(keyword),
                TokenTree::Ident(name),
                equals,
                TokenTree::Ident(pointer),
            ] if keyword == "type" && is_punct(Some(equals), '=') && pointer == "fn" => {
                Some(unraw(name))
            }
            _ => None,
        })
        .collect()
}

/// The function `runner`, registered in the module `modules`, names among
/// `functions`: what its documentation says, where one function answers.
fn resolved<'f>(
    functions: &'f BTreeMap<String, Vec<Function>>,
    runner: &[String],
    modules: &[String],
) -> Option<&'f Said> {
    let (name, leading) = runner.split_last()?;
    let candidates = functions.get(name)?;
    // A path from the target's root or from the registering module: its
    // function in that one module.
    let mut exact: Option<Vec<String>> = match leading.first().map(String::as_str) {
        Some("crate") => Some(Vec::new()),
        Some("self" | "super") => Some(modules.to_vec()),
        _ => None,
    };
    if let Some(exact) = &mut exact {
        for segment in leading.iter().skip(usize::from(leading[0] == "crate")) {
            match segment.as_str() {
                "self" => {}
                "super" => {
                    exact.pop()?;
                }
                _ => exact.push(segment.clone()),
            }
        }
    }
    let chosen: Vec<&Function> = if let Some(exact) = exact {
        candidates
            .iter()
            .filter(|function| function.modules == exact)
            .collect()
    } else if leading.is_empty() {
        let here: Vec<&Function> = candidates
            .iter()
            .filter(|function| function.modules == modules)
            .collect();
        if here.is_empty() {
            candidates.iter().collect()
        } else {
            here
        }
    } else {
        candidates
            .iter()
            .filter(|function| {
                function
                    .modules
                    .iter()
                    .rev()
                    .zip(leading.iter().rev())
                    .all(|(module, segment)| module == segment)
                    && function.modules.len() >= leading.len()
            })
            .collect()
    };
    match chosen.as_slice() {
        [one] => Some(&one.said),
        _ => None,
    }
}

/// The functions of the crates' libraries that register a test by the name
/// they are handed, `atomos_testkit::budget::trial` among them: the
/// wrappers of every file under a crate's `src/` that constructs one --
/// that writes `Trial::test` or `Test::new`, as rustfmt writes a path.
fn library_wrappers(tree: &Tree, rule: &'static str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for (path, bytes) in tree.under(&[CRATES]) {
        let constructs = |made: &[u8]| bytes.windows(made.len()).any(|window| window == made);
        if !path.contains("/src/")
            || !is_rust(path)
            || !(constructs(b"Trial::test") || constructs(b"Test::new"))
        {
            continue;
        }
        let Ok((_, tokens)) = lexed(path, bytes, rule) else {
            continue;
        };
        for (stream, _) in streams(tokens.clone()) {
            found.extend(wrappers(&stream));
        }
    }
    found
}

/// The tests of every `harness = false` target of `tree`, put in `tests`,
/// and the findings of `rule` for each registration it cannot name.
pub(super) fn tests(
    tree: &Tree,
    rule: &'static str,
    tests: &mut Vec<Test>,
    findings: &mut Vec<Finding>,
) {
    let shared = library_wrappers(tree, rule);
    for target in targets(tree, rule) {
        let files = modules(tree, &target.root, rule);
        let mut functions: BTreeMap<String, Vec<Function>> = BTreeMap::new();
        let mut forwarding = shared.clone();
        let mut pointers = BTreeSet::new();
        let mut tabled = BTreeSet::new();
        let read: Vec<(&Module, _)> = files
            .iter()
            .map(|file| (file, streams(file.tokens.clone())))
            .collect();
        for (file, streams) in &read {
            for (stream, inline) in streams {
                let mut within = file.modules.clone();
                within.extend(inline.iter().cloned());
                documented(stream, &within, &mut functions);
                forwarding.extend(wrappers(stream));
                pointers.extend(aliases(stream));
            }
        }
        for (_, streams) in &read {
            for (stream, _) in streams {
                tabled.extend(
                    (0..stream.len())
                        .filter_map(|at| table_at(stream, at, &pointers).map(|(name, _)| name)),
                );
            }
        }
        let mut registered = Vec::new();
        let mut forwarded = BTreeSet::new();
        for (file, streams) in &read {
            for (stream, inline) in streams {
                let mut within = file.modules.clone();
                within.extend(inline.iter().cloned());
                for registration in registrations(stream, &forwarding, &pointers) {
                    registered.push((file.path.clone(), within.clone(), registration));
                }
                for place in handed_on(stream, &forwarding, &tabled, &pointers) {
                    forwarded.insert((file.path.clone(), place));
                }
            }
        }
        if !tree.holds(&target.root) {
            findings.push(Finding {
                path: target.manifest.clone(),
                line: 0,
                column: 0,
                rule,
                message: format!(
                    "declares the test target {}, whose root {} the tree does not hold: \
                     name the file that is its root",
                    target.name, target.root
                ),
            });
        }
        if files.is_empty() {
            continue;
        }
        if registered.is_empty() {
            tests.push(Test {
                path: target.root.clone(),
                name: target.name.clone(),
                place: (1, 1),
                said: resolved(&functions, &["main".to_owned()], &[]).cloned(),
            });
        }
        for (path, within, registration) in registered {
            match registration {
                Ok(test) => tests.push(Test {
                    path,
                    name: test.name,
                    place: test.place,
                    said: test
                        .runner
                        .and_then(|runner| resolved(&functions, &runner, &within).cloned()),
                }),
                // A name a wrapper's caller or a table hands on.
                Err(place) if forwarded.contains(&(path.clone(), place)) => {}
                Err((line, column)) => findings.push(Finding {
                    path,
                    line,
                    column,
                    rule,
                    message: format!(
                        "registers the tests of the target {} by names that are no string \
                         literals, so that the suite cannot name them: write each name as one",
                        target.name
                    ),
                }),
            }
        }
    }
}
