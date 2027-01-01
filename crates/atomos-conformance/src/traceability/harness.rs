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
//! <runner>)` of a function of the target or of a crate's library, or of a
//! closure a binding of the target holds, that hands its first parameter to one
//! of the first two, or a row `("<name>", <runner>)` of a table -- a
//! constant's, a static's or a binding's array, or one a statement begins and a
//! method's call follows, whose type, or one of whose rows, names its runners
//! function pointers, `fn(..)` or a name the target gives a type that holds
//! one, an alias or a structure. A name is a string, or a constant of the
//! target that holds one, `const <NAME>: &str = "<name>";`, where no other
//! constant of its name holds another. A file is read once however often it is
//! declared. Its trace is the documentation of the function the runner names by
//! its path: from `crate`, `self` or `super`, the function of that name in that
//! one module; else the function of that name in the module the path's leading
//! segments end in, or, for a bare name, in the registering module, else the
//! one function of that name in the target. A runner that is a closure, or a
//! path no one function answers, has no documentation to carry its trace. A
//! registration whose name is neither is a finding, since the suite cannot name
//! its test -- unless the name is handed on: the parameter a wrapper is handed,
//! whose caller names the test, or, in the body of a function that names a
//! table, holds one that a statement begins, is handed a runner or is mapped
//! over a collection, `.map(trial)`, a binding, its field or its copy, `name`,
//! `test.name` or `name.clone()`, which the rows name. A target whose root the
//! tree does not hold is a finding; one whose files register none is one test,
//! its `main`, named as the target is.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use super::suite::{Said, Test, attributed, streams};
use crate::flat::{Delimiter, Stream, Token, Tokens};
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
    tokens: Arc<Tokens>,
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
        for (stream, inline) in streams(tokens.stream()) {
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
fn declared(stream: &[Token<'_>]) -> Vec<(String, Option<String>)> {
    let mut found = Vec::new();
    for (at, token) in stream.iter().enumerate() {
        let (Token::Ident(keyword), Some(Token::Ident(name))) = (token, stream.get(at + 1)) else {
            continue;
        };
        if keyword != "mod" || !is_punct(stream.get(at + 2), ';') {
            continue;
        }
        // Back over a visibility, then over the outer attributes before it.
        let mut before = at;
        if before > 0
            && matches!(&stream[before - 1], Token::Group(group) if group.delimiter() == Delimiter::Parenthesis)
        {
            before -= 1;
        }
        if before > 0 && matches!(&stream[before - 1], Token::Ident(word) if word == "pub") {
            before -= 1;
        }
        let mut written = None;
        while before >= 2
            && is_punct(stream.get(before - 2), '#')
            && let Token::Group(group) = &stream[before - 1]
        {
            let body: Vec<Token<'_>> = group.stream().into_iter().collect();
            if let [Token::Ident(key), equals, value] = body.as_slice()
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
    stream: &[Token<'_>],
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
            .position(|token| matches!(token, Token::Ident(word) if word.as_str() == name.as_str()))
            .map_or(end + 1, |name_at| end + name_at + 1);
    }
}

/// A test's entry as a registration writes it: its name's tokens and its
/// runner's.
type Entry<'a> = (Vec<Token<'a>>, Vec<Token<'a>>);

/// A test a file of a target registers.
struct Registered {
    /// Its name, as the string says it.
    name: String,
    /// The place of the string.
    place: (usize, usize),
    /// The segments of the path the runner is, where it is one.
    runner: Option<Vec<String>>,
}

/// What the files of a target say of how they register their tests, read
/// before their registrations are.
struct Known {
    /// The functions, and the closures bindings hold, that register a test
    /// by the name they are handed.
    wrappers: BTreeSet<String>,
    /// The names the target gives a type that holds a function pointer.
    aliases: BTreeSet<String>,
    /// The tables of tests, by the name of the item or binding.
    tables: BTreeSet<String>,
    /// The constants that hold a test's name, and the name each holds:
    /// none where two constants of one name hold two.
    names: BTreeMap<String, Option<String>>,
    /// The functions handed to a method by their names, `.map(trial)`:
    /// each handed its rows by the collection it is mapped over.
    mapped: BTreeSet<String>,
}

impl Known {
    /// The constant `constant`, which holds the test's name `test`: a name
    /// two constants give two tests names neither.
    fn name(&mut self, constant: String, test: String) {
        match self.names.get(&constant) {
            Some(Some(held)) if *held != test => {
                self.names.insert(constant, None);
            }
            Some(_) => {}
            None => {
                self.names.insert(constant, Some(test));
            }
        }
    }
}

/// The parts of the tokens within a group, `tokens`, separated by commas,
/// a trailing comma beginning none.
fn arguments(tokens: Stream<'_>) -> Vec<Vec<Token<'_>>> {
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
fn path(tokens: &[Token<'_>]) -> Option<Vec<String>> {
    let tokens = tokens
        .iter()
        .position(|token| matches!(token, Token::Ident(word) if word == "as"))
        .map_or(tokens, |cast| &tokens[..cast]);
    let mut at = usize::from(is_separator(tokens, 0)) * 2;
    let mut segments = Vec::new();
    loop {
        let Some(Token::Ident(word)) = tokens.get(at) else {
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
/// is a string literal or a constant among `names` that holds one, the
/// one of its name; else the place where a name was looked for.
fn registered(
    name: &[Token<'_>],
    runner: &[Token<'_>],
    names: &BTreeMap<String, Option<String>>,
) -> Result<Registered, (usize, usize)> {
    match name {
        [only] => string_value(only)
            .or_else(|| match only {
                Token::Ident(word) => names.get(&unraw(word)).cloned().flatten(),
                _ => None,
            })
            .map(|name| Registered {
                name,
                place: place(only.span()),
                runner: path(runner),
            })
            .ok_or_else(|| place(only.span())),
        [first, ..] => Err(place(first.span())),
        [] => Err(runner.first().map_or((0, 0), |token| place(token.span()))),
    }
}

/// Whether a `Trial::test(..)` or `Test::new(..)` of `tokens`, at any
/// depth, is given the name `first`.
fn constructs_with(tokens: &[Token<'_>], first: &str) -> bool {
    let named = |tokens: &[Token<'_>]| {
        constructions(tokens).iter().any(
            |(name, _)| matches!(name.as_slice(), [Token::Ident(word)] if word.as_str() == first),
        )
    };
    named(tokens)
        || tokens.iter().any(|token| match token {
            Token::Group(group) => streams(group.stream())
                .iter()
                .any(|(tokens, _)| named(tokens)),
            _ => false,
        })
}

/// The closure a binding of `stream` holds whose statement begins at `at`:
/// its name, its first parameter and its statement from the closure on --
/// `let <name> = |<first>: ..| ..;`.
fn closure_at<'s, 'a>(
    stream: &'s [Token<'a>],
    at: usize,
) -> Option<(String, String, &'s [Token<'a>])> {
    let (Some(Token::Ident(keyword)), Some(Token::Ident(name))) =
        (stream.get(at), stream.get(at + 1))
    else {
        return None;
    };
    let Some(Token::Ident(first)) = stream.get(at + 4) else {
        return None;
    };
    if keyword != "let" || !is_punct(stream.get(at + 2), '=') || !is_punct(stream.get(at + 3), '|')
    {
        return None;
    }
    let statement = &stream[at + 3..];
    let end = statement
        .iter()
        .position(|token| is_punct(Some(token), ';'))
        .unwrap_or(statement.len());
    Some((unraw(name), unraw(first), &statement[..end]))
}

/// The functions `stream` defines, and the closures its bindings hold,
/// that register a test by the name they are handed: one whose first
/// parameter is the name a `Trial::test(..)` or `Test::new(..)` of its body
/// is given -- `fn test(name: &'static str, body: fn()) -> Test {
/// Test::new(name, body) }`, `let trial = |name: &'static str, body: fn()|
/// Trial::test(name, body);`.
fn wrappers(stream: &[Token<'_>]) -> Vec<String> {
    let mut found = Vec::new();
    for at in 0..stream.len() {
        if let Some((name, first, statement)) = closure_at(stream, at)
            && constructs_with(statement, &first)
        {
            found.push(name);
        }
        let (Some(Token::Ident(keyword)), Some(Token::Ident(name))) =
            (stream.get(at), stream.get(at + 1))
        else {
            continue;
        };
        if keyword != "fn" {
            continue;
        }
        let Some(Token::Group(parameters)) = stream.get(at + 2) else {
            continue;
        };
        let Some(Token::Ident(first)) = parameters.stream().into_iter().next() else {
            continue;
        };
        // Its body, before the `;` that ends a declaration without one.
        let Some(body) = stream[at + 2..]
            .iter()
            .take_while(|token| !is_punct(Some(token), ';'))
            .find(|token| {
                matches!(token, Token::Group(group) if group.delimiter() == Delimiter::Brace)
            })
        else {
            continue;
        };
        if constructs_with(std::slice::from_ref(body), first.as_str()) {
            found.push(unraw(name));
        }
    }
    found
}

/// The arguments of every `Trial::test(..)` and `Test::new(..)` of
/// `stream`: its name's tokens and its runner's.
fn constructions<'a>(stream: &[Token<'a>]) -> Vec<Entry<'a>> {
    let mut found = Vec::new();
    for (at, token) in stream.iter().enumerate() {
        let Token::Ident(word) = token else {
            continue;
        };
        if (word == "Trial" || word == "Test")
            && is_separator(stream, at + 1)
            && let (Some(Token::Ident(made)), Some(Token::Group(called))) =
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

/// The tests `stream` registers, given what its target's files say,
/// `known`; and the place of each registration whose name is no string
/// literal, nor a constant that holds one.
fn registrations(stream: &[Token<'_>], known: &Known) -> Vec<Result<Registered, (usize, usize)>> {
    let mut found: Vec<Result<Registered, (usize, usize)>> = constructions(stream)
        .iter()
        .map(|(name, runner)| registered(name, runner, &known.names))
        .chain(
            inline(stream, &known.aliases)
                .iter()
                .map(|(name, runner)| registered(name, runner, &known.names)),
        )
        .collect();
    for (at, token) in stream.iter().enumerate() {
        let Token::Ident(word) = token else {
            continue;
        };
        let before = |back: usize| at.checked_sub(back).and_then(|before| stream.get(before));
        // A call, not the wrapper's definition, a method's call or a
        // construction counted above.
        if known.wrappers.contains(&unraw(word))
            && !matches!(before(1), Some(Token::Ident(keyword)) if keyword == "fn")
            && !is_punct(before(1), '.')
            && (at < 2
                || !is_separator(stream, at - 2)
                || !matches!(before(3), Some(Token::Ident(made)) if made == "Trial" || made == "Test"))
            && let Some(Token::Group(called)) = stream.get(at + 1)
            && called.delimiter() == Delimiter::Parenthesis
            && let [name, runner, ..] = arguments(called.stream()).as_slice()
        {
            found.push(registered(name, runner, &known.names));
        }
        // A structure's literal, not its definition.
        if word == "Test"
            && !matches!(before(1), Some(Token::Ident(keyword)) if keyword == "struct")
            && let Some(Token::Group(fields)) = stream.get(at + 1)
            && fields.delimiter() == Delimiter::Brace
        {
            let fields = arguments(fields.stream());
            let field = |wanted: &str| {
                fields.iter().find_map(|field| match field.as_slice() {
                    [Token::Ident(key), colon, value @ ..]
                        if key == wanted && is_punct(Some(colon), ':') =>
                    {
                        Some(value.to_vec())
                    }
                    _ => None,
                })
            };
            if let Some(named) = field("name") {
                found.push(registered(
                    &named,
                    &field("body").unwrap_or_default(),
                    &known.names,
                ));
            }
        }
        if let Some((_, rows)) = table_at(stream, at, &known.aliases) {
            found.extend(
                rows.iter()
                    .map(|(name, runner)| registered(name, runner, &known.names)),
            );
        }
    }
    found
}

/// The table of tests whose item or binding begins at `at` of `stream`:
/// its name and its rows `("name", runner)` -- an array a constant, a
/// static or a binding holds whose type, or one of whose rows, names its
/// runners function pointers, among them the target's `aliases`; not a
/// lifetime's `'static`, a `const fn` or a generic's `const N`.
fn table_at<'a>(
    stream: &[Token<'a>],
    at: usize,
    aliases: &BTreeSet<String>,
) -> Option<(String, Vec<Entry<'a>>)> {
    let Some(Token::Ident(word)) = stream.get(at) else {
        return None;
    };
    let before = at.checked_sub(1).and_then(|before| stream.get(before));
    if !(word == "const" || word == "static" || word == "let")
        || matches!(before, Some(Token::Punct(mark)) if "'<,*&".contains(mark.as_char()))
    {
        return None;
    }
    let mutable =
        usize::from(matches!(stream.get(at + 1), Some(Token::Ident(word)) if word == "mut"));
    let Some(Token::Ident(name)) = stream.get(at + 1 + mutable) else {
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
            Token::Group(group) if group.delimiter() == Delimiter::Bracket => Some(group.stream()),
            _ => None,
        })?;
    let rows = rows(value);
    let typed = names_a_runner(&statement[..equals], aliases)
        || rows
            .iter()
            .any(|(_, runner)| names_a_runner(runner, aliases));
    typed.then(|| (unraw(name), rows))
}

/// The rows `("<name>", <runner>)` of the array whose elements are
/// `value`: each row a tuple of two, an element of the array, its name a
/// literal or a word, which a constant may hold -- a group after a call's
/// name is the call's arguments.
fn rows<'a>(value: Stream<'a>) -> Vec<Entry<'a>> {
    let elements: Vec<Token<'a>> = value.into_iter().collect();
    elements
        .iter()
        .enumerate()
        .filter_map(|(index, row)| match row {
            Token::Group(row)
                if row.delimiter() == Delimiter::Parenthesis
                    && index
                        .checked_sub(1)
                        .is_none_or(|before| is_punct(elements.get(before), ',')) =>
            {
                match <[Vec<Token<'a>>; 2]>::try_from(arguments(row.stream())) {
                    Ok([name, runner])
                        if matches!(name.as_slice(), [Token::Literal(_) | Token::Ident(_)]) =>
                    {
                        Some((name, runner))
                    }
                    _ => None,
                }
            }
            _ => None,
        })
        .collect()
}

/// The rows of the tables of `stream` that no item or binding holds: each
/// an array that begins a statement and a method's call follows, `[("<name>",
/// <runner>), ..].into_iter()`, one of whose rows names its runner a
/// function pointer, among them the target's `aliases`.
fn inline<'a>(stream: &[Token<'a>], aliases: &BTreeSet<String>) -> Vec<Entry<'a>> {
    let mut found = Vec::new();
    for (at, token) in stream.iter().enumerate() {
        if let Token::Group(group) = token
            && group.delimiter() == Delimiter::Bracket
            && is_punct(stream.get(at + 1), '.')
            && at
                .checked_sub(1)
                .is_none_or(|before| is_punct(stream.get(before), ';'))
        {
            let rows = rows(group.stream());
            if rows
                .iter()
                .any(|(_, runner)| names_a_runner(runner, aliases))
            {
                found.extend(rows);
            }
        }
    }
    found
}

/// The places of the `Trial::test(..)` and `Test::new(..)` of `tokens`, at
/// any depth, whose name is handed on: the parameter `first`, where one is
/// named; else a binding, `name`, its field, `test.name`, or its copy,
/// `name.clone()` -- never a name made in place, which is the suite's to
/// read.
fn forwarded(tokens: &[Token<'_>], first: Option<&str>) -> Vec<(usize, usize)> {
    let mut read = vec![tokens.to_vec()];
    for token in tokens {
        if let Token::Group(group) = token {
            read.extend(
                streams(group.stream())
                    .into_iter()
                    .map(|(tokens, _)| tokens),
            );
        }
    }
    let handed = |name: &[Token<'_>]| match (name, first) {
        ([Token::Ident(word)], Some(first)) => word.as_str() == first,
        ([Token::Ident(_)], None) => true,
        ([Token::Ident(_), dot, Token::Ident(_)], None) => is_punct(Some(dot), '.'),
        // A binding's copy: `name.clone()`, `name.to_owned()`.
        (
            [
                Token::Ident(_),
                dot,
                Token::Ident(copied),
                Token::Group(called),
            ],
            None,
        ) => {
            is_punct(Some(dot), '.')
                && ["clone", "to_owned", "to_string"].contains(&copied.as_str())
                && called.stream().into_iter().next().is_none()
        }
        _ => false,
    };
    read.iter()
        .flat_map(|tokens| constructions(tokens))
        .filter(|(name, _)| handed(name))
        .filter_map(|(name, _)| name.first().map(|token| place(token.span())))
        .collect()
}

/// The functions `stream` hands a collection's method by their names:
/// `.map(trial)`, `.flat_map(trials)`, `.filter_map(trial)`.
fn mapped(stream: &[Token<'_>]) -> Vec<String> {
    let mut found = Vec::new();
    for at in 1..stream.len() {
        if let (Some(Token::Ident(method)), Some(Token::Group(called))) =
            (stream.get(at), stream.get(at + 1))
            && is_punct(stream.get(at - 1), '.')
            && ["map", "flat_map", "filter_map"].contains(&method.as_str())
            && called.delimiter() == Delimiter::Parenthesis
            && let [Token::Ident(function)] = called.stream().into_iter().collect::<Vec<_>>()[..]
        {
            found.push(unraw(&function));
        }
    }
    found
}

/// The names of the tables of tests whose items or bindings `stream`
/// holds, its target's `aliases` read.
fn tables(stream: &[Token<'_>], aliases: &BTreeSet<String>) -> Vec<String> {
    (0..stream.len())
        .filter_map(|at| table_at(stream, at, aliases).map(|(name, _)| name))
        .collect()
}

/// The places of the registrations of `stream` whose names are no string
/// literals but are handed on: each in the body of a wrapper among
/// `known`'s, a function or a binding's closure, which registers the name
/// its caller hands it, or of a function that names one of `known`'s
/// tables, holds a table that a statement begins, is handed a runner or
/// is mapped over a collection, and so registers its rows' names.
fn handed_on(stream: &[Token<'_>], known: &Known) -> BTreeSet<(usize, usize)> {
    let mut places = BTreeSet::new();
    for at in 0..stream.len() {
        if let Some((name, first, statement)) = closure_at(stream, at)
            && known.wrappers.contains(&name)
        {
            places.extend(forwarded(statement, Some(&first)));
        }
        let (Some(Token::Ident(keyword)), Some(Token::Ident(name))) =
            (stream.get(at), stream.get(at + 1))
        else {
            continue;
        };
        if keyword != "fn" {
            continue;
        }
        let Some((body, group)) = stream[at + 2..]
            .iter()
            .take_while(|token| !is_punct(Some(token), ';'))
            .find_map(|token| match token {
                Token::Group(group) if group.delimiter() == Delimiter::Brace => {
                    Some((token, group))
                }
                _ => None,
            })
        else {
            continue;
        };
        // Its parameters: a function handed its tests' runners, as a table
        // of names and runners whose rows its callers' tables write, hands
        // on their names.
        let parameters = stream[at + 2..]
            .iter()
            .take_while(|token| !is_punct(Some(token), ';'))
            .find_map(|token| match token {
                Token::Group(group) if group.delimiter() == Delimiter::Parenthesis => {
                    Some(group.stream().into_iter().collect::<Vec<_>>())
                }
                _ => None,
            })
            .unwrap_or_default();
        let handed = names_a_runner(&parameters, &known.aliases);
        let tabled = names_one(group.stream(), &known.tables)
            || streams(group.stream())
                .iter()
                .any(|(tokens, _)| !inline(tokens, &known.aliases).is_empty());
        let body = std::slice::from_ref(body);
        if handed || tabled || known.mapped.contains(&unraw(name)) {
            places.extend(forwarded(body, None));
        }
        if known.wrappers.contains(&unraw(name))
            && let Some(Token::Ident(first)) = parameters.first()
        {
            places.extend(forwarded(body, Some(first.as_str())));
        }
    }
    places
}

/// Whether `tokens` name one of `names`, at any depth.
fn names_one(tokens: Stream<'_>, names: &BTreeSet<String>) -> bool {
    tokens.into_iter().any(|token| match token {
        Token::Ident(word) => names.contains(&unraw(&word)),
        Token::Group(group) => names_one(group.stream(), names),
        Token::Punct(_) | Token::Literal(_) => false,
    })
}

/// Whether `tokens` name a function pointer, at any depth: `fn(..)`, or a
/// name the target gives one, among `aliases`.
fn names_a_runner(tokens: &[Token<'_>], aliases: &BTreeSet<String>) -> bool {
    tokens.iter().enumerate().any(|(at, token)| match token {
        Token::Ident(word) => {
            (word == "fn"
                && matches!(tokens.get(at + 1), Some(Token::Group(parameters))
                    if parameters.delimiter() == Delimiter::Parenthesis))
                || aliases.contains(&unraw(word))
        }
        Token::Group(group) => {
            names_a_runner(&group.stream().into_iter().collect::<Vec<_>>(), aliases)
        }
        Token::Punct(_) | Token::Literal(_) => false,
    })
}

/// The names `stream` gives a type that holds a function pointer, at any
/// depth: `type <name> = fn(..)`, a tuple of a test's name and its runner,
/// `type Named = (&'static str, fn(&Path))`, and a structure with a field
/// of one, `struct Test { name: &'static str, body: fn() }`.
fn aliases(stream: &[Token<'_>]) -> Vec<String> {
    let mut found = Vec::new();
    for at in 0..stream.len() {
        let (Some(Token::Ident(keyword)), Some(Token::Ident(name))) =
            (stream.get(at), stream.get(at + 1))
        else {
            continue;
        };
        let defined: Vec<Token<'_>> = if keyword == "type" && is_punct(stream.get(at + 2), '=') {
            stream[at + 3..]
                .iter()
                .take_while(|token| !is_punct(Some(token), ';'))
                .copied()
                .collect()
        } else if keyword == "struct" {
            // Its fields, a brace's or a tuple's, past its generics.
            stream[at + 2..]
                .iter()
                .take_while(|token| !is_punct(Some(token), ';'))
                .find_map(|token| match token {
                    Token::Group(group) if group.delimiter() != Delimiter::Bracket => {
                        Some(group.stream().into_iter().collect())
                    }
                    _ => None,
                })
                .unwrap_or_default()
        } else {
            continue;
        };
        if names_a_runner(&defined, &BTreeSet::new()) {
            found.push(unraw(name));
        }
    }
    found
}

/// The constants of `stream` that hold a test's name, each with the name:
/// `const <NAME>: &str = "<name>";`.
fn named(stream: &[Token<'_>]) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for at in 0..stream.len() {
        let (Some(Token::Ident(keyword)), Some(Token::Ident(name))) =
            (stream.get(at), stream.get(at + 1))
        else {
            continue;
        };
        if keyword != "const" || !is_punct(stream.get(at + 2), ':') {
            continue;
        }
        let statement: Vec<&Token<'_>> = stream[at + 3..]
            .iter()
            .take_while(|token| !is_punct(Some(token), ';'))
            .collect();
        let Some(equals) = statement
            .iter()
            .position(|token| is_punct(Some(token), '='))
        else {
            continue;
        };
        // A string's type alone: `&str` or `&'static str`, no array's.
        let typed = &statement[..equals];
        if typed
            .iter()
            .any(|token| matches!(token, Token::Ident(word) if word == "str"))
            && !typed.iter().any(|token| matches!(token, Token::Group(_)))
            && let [value] = &statement[equals + 1..]
            && let Some(test) = string_value(value)
        {
            found.push((unraw(name), test));
        }
    }
    found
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
        for (stream, _) in streams(tokens.stream()) {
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
        let mut known = Known {
            wrappers: shared.clone(),
            aliases: BTreeSet::new(),
            tables: BTreeSet::new(),
            names: BTreeMap::new(),
            mapped: BTreeSet::new(),
        };
        let read: Vec<(&Module, _)> = files
            .iter()
            .map(|file| (file, streams(file.tokens.stream())))
            .collect();
        for (file, streams) in &read {
            for (stream, inline) in streams {
                let mut within = file.modules.clone();
                within.extend(inline.iter().cloned());
                documented(stream, &within, &mut functions);
                known.wrappers.extend(wrappers(stream));
                known.aliases.extend(aliases(stream));
                known.mapped.extend(mapped(stream));
                for (constant, test) in named(stream) {
                    known.name(constant, test);
                }
            }
        }
        for (_, streams) in &read {
            for (stream, _) in streams {
                known.tables.extend(tables(stream, &known.aliases));
            }
        }
        let mut registered = Vec::new();
        let mut forwarded = BTreeSet::new();
        for (file, streams) in &read {
            for (stream, inline) in streams {
                let mut within = file.modules.clone();
                within.extend(inline.iter().cloned());
                for registration in registrations(stream, &known) {
                    registered.push((file.path.clone(), within.clone(), registration));
                }
                for place in handed_on(stream, &known) {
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
