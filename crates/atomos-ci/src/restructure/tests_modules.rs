// SPDX-License-Identifier: Apache-2.0

//! Every inline test module moved into a file of its own, and back (the
//! transform T; roadmap M3.83, CONTRIBUTING §5d rule 29 as M3.79 replaces
//! it).
//!
//! A module's tests are `#[cfg(test)] mod tests { ... }` at the file's top
//! level, its last item (rule 29). Moved, the file keeps `#[cfg(test)] mod
//! tests;` where the block was, and the block's body, one indentation less,
//! goes into `tests.rs` beside the module: `src/tests.rs` for a crate's
//! root, `foo/tests.rs` for `foo/mod.rs`. A leaf module `foo.rs` becomes the
//! folder `foo/` -- `foo/mod.rs` and `foo/tests.rs` -- since a module with
//! submodules is `foo/mod.rs` (rule 9). The new file begins with its
//! parent's licence line and a line of documentation, unless its body
//! begins with its own; a line that begins inside a string keeps its
//! indentation, being the string's value. Each moved module's property
//! tests' regression file moves to where proptest looks for the tests' file
//! -- `src/foo/tests.proptest-regressions` for `src/foo.proptest-regressions`
//! beside it, where atomos-testkit's configuration keeps them, and
//! `proptest-regressions/foo/tests.txt` for proptest's own default
//! `proptest-regressions/foo.txt` -- and every path
//! that names a moved file is rewritten as the structure's move rewrites
//! its own ([`super::text`]).
//!
//! A module is left as it is, and said, where moving it would change what
//! the compiler reads: a file another reaches by `#[path]` or `include!`
//! (its `mod tests;` would resolve beside the other), a file a program
//! reads by `include_str!` or `include_bytes!` -- itself, too, as a test
//! that finds its marks in its own source does -- (its tests would be gone
//! from the text it reads), a target's root other
//! than a crate's `lib.rs` and `main.rs` (a test target's `tests.rs` would be
//! a target of its own), a program's `main.rs` beside a library's `lib.rs`
//! (both would name `src/tests.rs`), a body with a line the block does not
//! indent, and a place already taken.
//!
//! [`joined`] is the inverse: the same modules back in their files, a
//! folder that holds nothing but `mod.rs` and `tests.rs` -- and the cases
//! its tests keep beside them -- the leaf module `foo.rs` again.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use atomos_lexical_path::lexically_normal;

use super::lexer::{self, Start};
use super::map::Map;
use super::text::{self, Rewriter};
use super::tree::{Entry, Tree};

/// The licence line every source file begins with (§11).
const LICENCE: &str = "// SPDX-License-Identifier: ";

/// The block's indentation, which the module's own file does not have.
const INDENT: &str = "    ";

/// Why a test module stayed in its file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Why {
    /// Another file reaches it by `#[path]` or `include!`.
    Reached,
    /// A program reads its text by `include_str!` or `include_bytes!`.
    Read,
    /// It is a target's root other than a crate's library or program.
    Target,
    /// A program's root beside its crate's library.
    BesideLibrary,
    /// A line of its body, by number in its file, that the block does not
    /// indent by four spaces.
    Unindented(usize),
    /// A path the move would write is taken.
    Taken(String),
    /// Its file does not begin with its licence line.
    Unlicensed,
}

/// A test module left in its file, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Left {
    /// The file.
    pub path: String,
    /// Why.
    pub why: Why,
}

impl std::fmt::Display for Left {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let path = &self.path;
        match &self.why {
            Why::Reached => write!(
                formatter,
                "{path}: another file reaches it by #[path] or include!"
            ),
            Why::Read => write!(
                formatter,
                "{path}: a program reads its text by include_str! or include_bytes!"
            ),
            Why::Target => write!(
                formatter,
                "{path}: a target's root, whose tests.rs would be read as a target of its own"
            ),
            Why::BesideLibrary => write!(
                formatter,
                "{path}: a program beside its crate's library, both naming src/tests.rs"
            ),
            Why::Unindented(line) => write!(
                formatter,
                "{path}:{line}: a line of the test module the block does not indent by four spaces"
            ),
            Why::Taken(taken) => write!(formatter, "{path}: {taken} is taken"),
            Why::Unlicensed => write!(
                formatter,
                "{path}: no licence line to begin its tests' file with"
            ),
        }
    }
}

/// A test module found in a file: the lines of `#[cfg(test)]`, of the
/// module's opening and of its closing brace, and the visibility it is
/// declared with.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Inline {
    open: usize,
    close: usize,
    visibility: String,
}

/// A module that moves: its file before and after, its tests' file, and
/// where its test module is.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Split {
    source: String,
    module: String,
    tests: String,
    inline: Inline,
}

/// `tree` with every test module it can move moved, the map of the files
/// that moved (each moved module's own, where it became a folder, and its
/// regression file), and the modules left, each with why.
#[must_use]
pub fn split(tree: &Tree) -> (Tree, Map, Vec<Left>) {
    let roots = roots(tree);
    let reached = reached(tree);
    let mut splits = Vec::new();
    let mut left = Vec::new();
    for (path, entry) in tree.iter() {
        let Some(text) = entry.text().filter(|_| text::extended(path, "rs")) else {
            continue;
        };
        let Some(root) = roots
            .iter()
            .find(|root| path.starts_with(&format!("{root}/")))
        else {
            continue;
        };
        let Some(inline) = inline(text) else {
            continue;
        };
        let mut leave = |why| {
            left.push(Left {
                path: path.to_owned(),
                why,
            });
        };
        match planned(tree, root, path, &reached, inline.clone()) {
            Err(why) => leave(why),
            Ok(split) => match body(text, &inline) {
                Err(line) => leave(Why::Unindented(line)),
                Ok(_) if !text.starts_with(LICENCE) => leave(Why::Unlicensed),
                Ok(_) => splits.push(split),
            },
        }
    }
    let mut moves = BTreeMap::new();
    for split in &splits {
        if split.module != split.source {
            moves.insert(split.source.clone(), split.module.clone());
        }
        for (from, to) in regressions(&split.source)
            .into_iter()
            .zip(regressions(&split.tests))
        {
            if tree.get(&from).is_some() {
                moves.insert(from, to);
            }
        }
    }
    let map = Map::new(moves);
    let rewriter = Rewriter::new(&map, tree);
    let mut written = Tree::new();
    let sources: BTreeMap<&str, &Split> = splits
        .iter()
        .map(|split| (split.source.as_str(), split))
        .collect();
    for (path, entry) in tree.iter() {
        let Some(split) = sources.get(path) else {
            let after = map.image(path).into_owned();
            written.insert(after.clone(), rewritten(&rewriter, path, &after, entry));
            continue;
        };
        let text = entry.text().unwrap_or_default();
        let (parent, tests) = parted(text, &split.inline, &heading(tree, &roots, &split.tests));
        written.insert(
            split.module.clone(),
            Entry {
                kind: entry.kind,
                bytes: rewriter.rewrite(&parent, path, &split.module).into_bytes(),
            },
        );
        written.insert(
            split.tests.clone(),
            Entry::file(rewriter.rewrite(&tests, path, &split.tests)),
        );
    }
    (written, map, left)
}

/// `tree` with every test module [`split`] moved back into its file, and
/// the map of the files that moved back.
#[must_use]
pub fn joined(tree: &Tree) -> (Tree, Map) {
    let roots = roots(tree);
    let mut joins = Vec::new();
    for (path, entry) in tree.iter() {
        let Some(root) = roots
            .iter()
            .find(|root| path.starts_with(&format!("{root}/")))
        else {
            continue;
        };
        let Some(text) = entry.text() else {
            continue;
        };
        let Some((at, _)) = declared(text) else {
            continue;
        };
        let tests = format!("{}/tests.rs", folder(path));
        let heading = heading(tree, &roots, &tests);
        let Some(body) = tree
            .text(&tests)
            .and_then(|tests| unheaded(tests, text, &heading))
        else {
            continue;
        };
        let source = demoted(tree, root, path, &tests);
        joins.push((path.to_owned(), source, tests, at, body.to_owned()));
    }
    let mut moves = BTreeMap::new();
    for (module, source, tests, _, _) in &joins {
        if module != source {
            moves.insert(module.clone(), source.clone());
        }
        for (from, to) in regressions(tests).into_iter().zip(regressions(source)) {
            if tree.get(&from).is_some() {
                moves.insert(from, to);
            }
        }
    }
    let map = Map::new(moves);
    let rewriter = Rewriter::new(&map, tree);
    let tests: BTreeSet<&str> = joins.iter().map(|join| join.2.as_str()).collect();
    let mut returned = Tree::new();
    for (path, entry) in tree.iter().filter(|(path, _)| !tests.contains(path)) {
        let after = map.image(path).into_owned();
        returned.insert(after.clone(), rewritten(&rewriter, path, &after, entry));
    }
    for (module, source, tests, at, body) in &joins {
        let text = returned.text(source).unwrap_or_default();
        let whole = rejoined(text, *at, body);
        // The body's own paths, read from where it was.
        let body_after = rewriter.rewrite(&whole, tests, source);
        let kind = tree
            .get(module)
            .map_or(super::tree::Kind::File, |entry| entry.kind);
        let count = body.split_inclusive('\n').count();
        let bytes = merged(&whole, &body_after, *at, count).into_bytes();
        returned.insert(source.clone(), Entry { kind, bytes });
    }
    (returned, map)
}

/// `entry` at `before`, its text rewritten where it has one and the move's
/// rules read it.
fn rewritten(rewriter: &Rewriter<'_>, before: &str, after: &str, entry: &Entry) -> Entry {
    match entry.text().filter(|_| super::rewritable(before)) {
        Some(text) => Entry {
            kind: entry.kind,
            bytes: rewriter.rewrite(text, before, after).into_bytes(),
        },
        None => entry.clone(),
    }
}

/// Every crate's root under `crates/`: each directory with a manifest.
fn roots(tree: &Tree) -> Vec<String> {
    let mut roots: Vec<String> = tree
        .paths()
        .filter(|path| path.starts_with("crates/"))
        .filter_map(|path| path.strip_suffix("/Cargo.toml"))
        .map(str::to_owned)
        .collect();
    // The deepest first, so that the first found is the crate a file is in.
    roots.sort_by_key(|root| std::cmp::Reverse(root.len()));
    roots
}

/// The words that make a Rust file reach another's source, and why a file
/// so reached keeps its tests: `#[path]` and `include!` compile it as a
/// module of the file that says them, `include_str!` and `include_bytes!`
/// read its text into a program.
const REACHING: [(&str, Why); 4] = [
    ("#[path = \"", Why::Reached),
    ("include!(\"", Why::Reached),
    ("include_str!(\"", Why::Read),
    ("include_bytes!(\"", Why::Read),
];

/// Every file a Rust file reaches by [`REACHING`]'s words, read from the
/// directory of the file that says them and from its folder, and why it
/// keeps its tests: a file compiled elsewhere before one only read.
fn reached(tree: &Tree) -> BTreeMap<String, Why> {
    let mut reached = BTreeMap::new();
    for (path, entry) in tree.iter().filter(|(path, _)| text::extended(path, "rs")) {
        let Some(text) = entry.text() else {
            continue;
        };
        for (word, why) in &REACHING {
            for (at, _) in text.match_indices(word) {
                let named = &text[at + word.len()..];
                let named = &named[..named.find('"').unwrap_or(0)];
                for directory in [parent(path).to_owned(), folder(path)] {
                    let joined = Path::new(&directory).join(named);
                    let file = lexically_normal(&joined).to_string_lossy().into_owned();
                    if *why == Why::Reached {
                        reached.insert(file, Why::Reached);
                    } else {
                        reached.entry(file).or_insert(Why::Read);
                    }
                }
            }
        }
    }
    reached
}

/// The directory `path` is in.
fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(directory, _)| directory)
}

/// The folder a module's own submodules are in: its directory for a
/// root or `mod.rs`, a folder of its name for a leaf module `foo.rs`.
fn folder(path: &str) -> String {
    let name = path.rsplit('/').next().unwrap_or(path);
    if matches!(name, "lib.rs" | "main.rs" | "mod.rs") {
        parent(path).to_owned()
    } else {
        path.trim_end_matches(".rs").to_owned()
    }
}

/// Where the module at `path` of the crate at `root` and its tests go, or
/// why it stays.
fn planned(
    tree: &Tree,
    root: &str,
    path: &str,
    reached: &BTreeMap<String, Why>,
    inline: Inline,
) -> Result<Split, Why> {
    let inside = &path[root.len() + 1..];
    let name = inside.rsplit('/').next().unwrap_or(inside);
    let target_root = match inside.split_once('/') {
        Some(("src", rest)) => rest.starts_with("bin/"),
        Some(("tests", rest)) => {
            !rest.contains('/') || rest.ends_with("/main.rs") && rest.matches('/').count() == 1
        }
        _ => true,
    };
    if target_root || inside == "build.rs" {
        return Err(Why::Target);
    }
    if let Some(why) = reached.get(path) {
        return Err(why.clone());
    }
    if inside == "src/main.rs" && tree.get(&format!("{root}/src/lib.rs")).is_some() {
        return Err(Why::BesideLibrary);
    }
    let folder = folder(path);
    let tests = format!("{folder}/tests.rs");
    let module = if matches!(name, "lib.rs" | "main.rs" | "mod.rs") {
        path.to_owned()
    } else {
        format!("{folder}/mod.rs")
    };
    for taken in [&tests, &module] {
        if taken != path && tree.get(taken).is_some() {
            return Err(Why::Taken(taken.clone()));
        }
    }
    Ok(Split {
        source: path.to_owned(),
        module,
        tests,
        inline,
    })
}

/// Each place proptest may keep the regressions of the tests in the file
/// at `path`, as the tests' configuration names it: beside the file as
/// `.proptest-regressions`, where atomos-testkit's configuration keeps them
/// (`FileFailurePersistence::WithSource`, `atomos_testkit::properties`),
/// and proptest's own default, beside the nearest `src` above the file in
/// `proptest-regressions/` and as `.txt` (`SourceParallel`; where there is
/// no `src`, beside the file too).
fn regressions(path: &str) -> [String; 2] {
    let stem = path.trim_end_matches(".rs");
    let beside = format!("{stem}.proptest-regressions");
    let parallel = match stem.rfind("/src/") {
        Some(at) => format!(
            "{}/proptest-regressions/{}.txt",
            &stem[..at],
            &stem[at + 5..]
        ),
        None => beside.clone(),
    };
    [beside, parallel]
}

/// `text`, a Rust file, without its test module -- the block before T, or
/// the declaration T leaves in its place -- and the `#[cfg(test)]` line
/// above it: the part a program's build reads, which T must not change.
#[must_use]
pub fn product(text: &str) -> String {
    let (first, last) = if let Some(inline) = inline(text) {
        (inline.open - 1, inline.close)
    } else if let Some((at, _)) = declared(text) {
        (at - 1, at)
    } else {
        return text.to_owned();
    };
    text.split_inclusive('\n')
        .enumerate()
        .filter(|(at, _)| *at < first || *at > last)
        .map(|(_, line)| line)
        .collect()
}

/// The test module of `text`, where it has one at its top level.
fn inline(text: &str) -> Option<Inline> {
    let lines: Vec<&str> = text.lines().collect();
    let starts = lexer::starts(text);
    let open = (1..lines.len()).find(|&at| {
        starts[at] == Start::Code(0)
            && lines[at - 1] == "#[cfg(test)]"
            && visibility(lines[at], " {").is_some()
    })?;
    let close =
        (open + 1..lines.len()).find(|&at| starts[at] == Start::Code(1) && lines[at] == "}")?;
    Some(Inline {
        open,
        close,
        visibility: visibility(lines[open], " {")?.to_owned(),
    })
}

/// The visibility `line` declares the test module with, ended by `end`:
/// `mod tests {` or `pub(crate) mod tests;`.
fn visibility<'a>(line: &'a str, end: &str) -> Option<&'a str> {
    let visibility = line.strip_suffix(end)?.strip_suffix("mod tests")?;
    matches!(visibility, "" | "pub " | "pub(crate) " | "pub(super) ").then_some(visibility)
}

/// The test module's body, one indentation less, or the number of the
/// first line of it the block does not indent.
fn body(text: &str, inline: &Inline) -> Result<String, usize> {
    let starts = lexer::starts(text);
    let mut body = String::new();
    for (at, line) in text
        .split_inclusive('\n')
        .enumerate()
        .take(inline.close)
        .skip(inline.open + 1)
    {
        let content = line.trim_end_matches('\n');
        if starts[at] == Start::String || content.is_empty() {
            body.push_str(line);
        } else if let Some(rest) = line
            .strip_prefix(INDENT)
            .filter(|rest| !rest.trim().is_empty() && !rest.starts_with('\t'))
        {
            body.push_str(rest);
        } else {
            return Err(at + 1);
        }
    }
    Ok(body)
}

/// `text` without its test module's block, `#[cfg(test)] mod tests;` in
/// its place, and the tests' file: the licence line, the documentation
/// `heading` says -- unless the body begins with its own -- and the body.
fn parted(text: &str, inline: &Inline, heading: &str) -> (String, String) {
    let body = body(text, inline).unwrap_or_default();
    let mut parent = String::new();
    for (at, line) in text.split_inclusive('\n').enumerate() {
        if at == inline.open {
            parent.push_str(&inline.visibility);
            parent.push_str("mod tests;\n");
        } else if at < inline.open || at > inline.close {
            parent.push_str(line);
        }
    }
    let licence = text.lines().next().unwrap_or_default();
    let tests = if body.starts_with("//!") {
        format!("{licence}\n\n{body}")
    } else {
        format!("{licence}\n\n{heading}\n\n{body}")
    };
    (parent, tests)
}

/// The documentation line of the tests' file at `tests` of `tree`: the
/// module it tests, as a path from its target's root -- `src/` for a
/// crate's library or program, `tests/` or a test target's own folder.
fn heading(tree: &Tree, roots: &[String], tests: &str) -> String {
    let root = roots
        .iter()
        .find(|root| tests.starts_with(&format!("{root}/")))
        .map_or("", String::as_str);
    let inside = tests.get(root.len() + 1..).unwrap_or(tests);
    let module = parent(inside);
    let module = match module.split_once('/') {
        Some(("tests", rest)) => match rest.split_once('/') {
            Some((target, rest))
                if tree
                    .get(&format!("{root}/tests/{target}/main.rs"))
                    .is_some() =>
            {
                rest
            }
            _ => rest,
        },
        _ => module
            .strip_prefix("src")
            .map_or(module, |rest| rest.trim_start_matches('/')),
    };
    let path: Vec<&str> = std::iter::once("crate")
        .chain(module.split('/').filter(|part| !part.is_empty()))
        .collect();
    format!("//! Unit tests of `{}`.", path.join("::"))
}

/// The line of `text` that declares a moved test module, and its
/// visibility.
fn declared(text: &str) -> Option<(usize, &str)> {
    let lines: Vec<&str> = text.lines().collect();
    let starts = lexer::starts(text);
    (1..lines.len()).find_map(|at| {
        let visibility = visibility(lines[at], ";")?;
        (starts[at] == Start::Code(0) && lines[at - 1] == "#[cfg(test)]")
            .then_some((at, visibility))
    })
}

/// The body of the tests' file `tests`, its header taken off, where it has
/// the header [`parted`] writes for the module of `parent`.
fn unheaded<'a>(tests: &'a str, parent: &str, heading: &str) -> Option<&'a str> {
    let licence = parent
        .lines()
        .next()
        .filter(|line| line.starts_with(LICENCE))?;
    let rest = tests.strip_prefix(licence)?.strip_prefix("\n\n")?;
    Some(
        rest.strip_prefix(heading)
            .and_then(|rest| rest.strip_prefix("\n\n"))
            .unwrap_or(rest),
    )
}

/// Where the module at `path`, whose tests are at `tests`, was before it
/// was split: `foo.rs` for a folder that holds nothing else but the cases
/// its tests keep beside them, never a test target's root.
fn demoted(tree: &Tree, root: &str, path: &str, tests: &str) -> String {
    let Some(folder) = path.strip_suffix("/mod.rs") else {
        return path.to_owned();
    };
    let [kept, _] = regressions(tests);
    let only = tree
        .below(folder)
        .all(|(inside, _)| inside == path || inside == tests || inside == kept);
    let leaf = format!("{folder}.rs");
    if only && parent(&leaf) != format!("{root}/tests") {
        leaf
    } else {
        path.to_owned()
    }
}

/// `text` with the declaration at line `at` made the block of `body`,
/// indented again.
fn rejoined(text: &str, at: usize, body: &str) -> String {
    let starts = lexer::starts(body);
    let mut indented = String::new();
    for (number, line) in body.split_inclusive('\n').enumerate() {
        if starts[number] == Start::String || line == "\n" {
            indented.push_str(line);
        } else {
            indented.push_str(INDENT);
            indented.push_str(line);
        }
    }
    let mut whole = String::new();
    for (number, line) in text.split_inclusive('\n').enumerate() {
        if number == at {
            let visibility = visibility(line.trim_end_matches('\n'), ";").unwrap_or_default();
            whole.push_str(visibility);
            whole.push_str("mod tests {\n");
            whole.push_str(&indented);
            whole.push_str("}\n");
        } else {
            whole.push_str(line);
        }
    }
    whole
}

/// `whole` with the lines of its test module's body -- the `count` lines
/// after line `at` -- taken from `body_after`: the rest of the file was
/// rewritten as the file's own, the body as the tests' file's.
fn merged(whole: &str, body_after: &str, at: usize, count: usize) -> String {
    let mut merged = String::new();
    for ((number, own), theirs) in whole
        .split_inclusive('\n')
        .enumerate()
        .zip(body_after.split_inclusive('\n'))
    {
        merged.push_str(if number > at && number <= at + count {
            theirs
        } else {
            own
        });
    }
    merged
}

#[cfg(test)]
mod tests {
    use proptest::strategy::Strategy as _;

    use super::{Left, Why, joined, product, reached, regressions, split};
    use crate::restructure::tree::{Entry, Tree};

    const LIB: &str = "// SPDX-License-Identifier: Apache-2.0\n\n//! A crate.\n\npub fn f() -> &'static str {\n    include_str!(\"../data/x\")\n}\n\n#[cfg(test)]\nmod tests {\n    use super::f;\n\n    const TEXT: &str = \"a\n  b {\";\n\n    #[test]\n    fn it() {\n        assert_eq!(f(), include_str!(\"../data/x\"));\n    }\n}\n";

    fn tree(files: &[(&str, &str)]) -> Tree {
        files
            .iter()
            .map(|(path, text)| ((*path).to_owned(), Entry::file(*text)))
            .collect()
    }

    /// Verifies: REQ-CI-599. Technique: partition. Oracle: specification.
    /// What a program's build reads of a file is the file without its test
    /// module: the block before T and the declaration T leaves alike; a
    /// file without one is read whole.
    #[test]
    fn a_file_s_product_is_the_file_without_its_tests() {
        let read = product(LIB);
        assert_eq!(read, LIB[..LIB.find("#[cfg(test)]").expect("a module")]);
        assert_eq!(
            product(&format!("{read}#[cfg(test)]\npub(crate) mod tests;\n")),
            read
        );
        assert_eq!(product("fn a() {}\n"), "fn a() {}\n");
    }

    /// Verifies: REQ-CI-598. Technique: scenario. Oracle: specification.
    #[test]
    fn a_crate_s_root_keeps_its_module_and_its_tests_go_beside_it() {
        let before = tree(&[
            ("crates/a/Cargo.toml", "[package]\n"),
            ("crates/a/src/lib.rs", LIB),
            ("crates/a/data/x", "x"),
        ]);
        let (after, map, left) = split(&before);
        assert_eq!(left, []);
        assert!(map.is_empty());
        assert_eq!(
            after.text("crates/a/src/lib.rs"),
            Some(
                "// SPDX-License-Identifier: Apache-2.0\n\n//! A crate.\n\npub fn f() -> &'static str {\n    include_str!(\"../data/x\")\n}\n\n#[cfg(test)]\nmod tests;\n"
            )
        );
        assert_eq!(
            after.text("crates/a/src/tests.rs"),
            Some(
                "// SPDX-License-Identifier: Apache-2.0\n\n//! Unit tests of `crate`.\n\nuse super::f;\n\nconst TEXT: &str = \"a\n  b {\";\n\n#[test]\nfn it() {\n    assert_eq!(f(), include_str!(\"../data/x\"));\n}\n"
            )
        );
        let (back, _) = joined(&after);
        assert_eq!(back, before);
    }

    /// Verifies: REQ-CI-598. Technique: scenario. Oracle: specification.
    #[test]
    fn a_leaf_module_becomes_a_folder_and_its_paths_and_regressions_follow() {
        let leaf = LIB.replace("//! A crate.", "//! A leaf.");
        let before = tree(&[
            ("crates/a/Cargo.toml", "[package]\n"),
            (
                "crates/a/src/lib.rs",
                "// SPDX-License-Identifier: Apache-2.0\n\nmod b;\n",
            ),
            ("crates/a/src/b.rs", &leaf),
            ("crates/a/proptest-regressions/b.txt", "cc 1\n"),
            ("crates/a/src/b.proptest-regressions", "cc 2\n"),
            ("crates/a/data/x", "x"),
            ("docs/x.md", "See `crates/a/src/b.rs:3`.\n"),
        ]);
        let (after, map, left) = split(&before);
        assert_eq!(left, []);
        assert_eq!(map.image("crates/a/src/b.rs"), "crates/a/src/b/mod.rs");
        assert_eq!(
            after.paths().collect::<Vec<_>>(),
            [
                "crates/a/Cargo.toml",
                "crates/a/data/x",
                "crates/a/proptest-regressions/b/tests.txt",
                "crates/a/src/b/mod.rs",
                "crates/a/src/b/tests.proptest-regressions",
                "crates/a/src/b/tests.rs",
                "crates/a/src/lib.rs",
                "docs/x.md",
            ]
        );
        assert!(
            after
                .text("crates/a/src/b/mod.rs")
                .unwrap()
                .contains("include_str!(\"../../data/x\")")
        );
        assert!(
            after
                .text("crates/a/src/b/tests.rs")
                .unwrap()
                .contains("//! Unit tests of `crate::b`.\n")
        );
        assert!(
            after
                .text("crates/a/src/b/tests.rs")
                .unwrap()
                .contains("include_str!(\"../../data/x\")")
        );
        assert_eq!(
            after.text("docs/x.md"),
            Some("See `crates/a/src/b/mod.rs:3`.\n")
        );
        let (back, _) = joined(&after);
        assert_eq!(back, before);
    }

    /// Verifies: REQ-CI-598. Technique: partition. Oracle: specification.
    #[test]
    fn a_module_with_its_own_documentation_and_a_test_target_s_module_move_too() {
        let documented = "// SPDX-License-Identifier: GPL-3.0-or-later\n\n#[cfg(test)]\npub(crate) mod tests {\n    //! Its own.\n\n    #[test]\n    fn t() {}\n}\n";
        let before = tree(&[
            ("crates/a/Cargo.toml", "[package]\n"),
            ("crates/a/src/c/mod.rs", documented),
            (
                "crates/a/src/c/d.rs",
                "// SPDX-License-Identifier: Apache-2.0\n",
            ),
            ("crates/a/tests/t/main.rs", "mod m;\n"),
            (
                "crates/a/tests/t/m.rs",
                &documented.replace("pub(crate) ", ""),
            ),
            ("crates/a/tests/common/mod.rs", documented),
        ]);
        let (after, _, left) = split(&before);
        assert_eq!(left, []);
        assert_eq!(
            after.text("crates/a/src/c/tests.rs"),
            Some(
                "// SPDX-License-Identifier: GPL-3.0-or-later\n\n//! Its own.\n\n#[test]\nfn t() {}\n"
            )
        );
        assert!(
            after
                .text("crates/a/src/c/mod.rs")
                .unwrap()
                .ends_with("#[cfg(test)]\npub(crate) mod tests;\n")
        );
        assert!(after.get("crates/a/tests/t/m/tests.rs").is_some());
        assert!(after.get("crates/a/tests/common/tests.rs").is_some());
        let (back, _) = joined(&after);
        assert_eq!(back, before);
    }

    /// Verifies: REQ-CI-598. Technique: partition. Oracle: specification.
    #[test]
    fn a_module_moving_would_change_what_the_compiler_reads_stays_and_is_said() {
        let before = tree(&[
            ("crates/a/Cargo.toml", "[package]\n"),
            ("crates/a/src/lib.rs", LIB),
            ("crates/a/src/main.rs", LIB),
            ("crates/a/src/bin/x.rs", LIB),
            ("crates/a/src/build.rs", LIB),
            ("crates/a/build.rs", LIB),
            ("crates/a/tests/t.rs", "#[path = \"w/p.rs\"]\nmod p;\n"),
            ("crates/a/tests/w/p.rs", LIB),
            ("crates/a/tests/w/main.rs", LIB),
            (
                "crates/a/src/u.rs",
                &LIB.replace("    use super::f;", "  use super::f;"),
            ),
            (
                "crates/a/src/v.rs",
                &LIB.replace("    use super::f;", "    \n"),
            ),
            (
                "crates/a/src/s.rs",
                &LIB.replace("// SPDX-License-Identifier: Apache-2.0\n", ""),
            ),
            ("crates/a/src/k.rs", LIB),
            ("crates/a/src/k/tests.rs", "x"),
            ("crates/a/src/plain.rs", "fn f() {}\n"),
            ("crates/a/benches/b.rs", LIB),
            ("crates/a/src/data.bin", "\u{0}"),
            ("other/x.rs", LIB),
        ]);
        let (after, _, mut left) = split(&before);
        left.sort_by(|a, b| a.path.cmp(&b.path));
        let left: Vec<(&str, Why)> = left
            .iter()
            .map(|Left { path, why }| (path.as_str(), why.clone()))
            .collect();
        assert_eq!(
            left,
            [
                ("crates/a/benches/b.rs", Why::Target),
                ("crates/a/build.rs", Why::Target),
                ("crates/a/src/bin/x.rs", Why::Target),
                (
                    "crates/a/src/k.rs",
                    Why::Taken("crates/a/src/k/tests.rs".to_owned())
                ),
                ("crates/a/src/main.rs", Why::BesideLibrary),
                ("crates/a/src/s.rs", Why::Unlicensed),
                ("crates/a/src/u.rs", Why::Unindented(11)),
                ("crates/a/src/v.rs", Why::Unindented(11)),
                ("crates/a/tests/w/main.rs", Why::Target),
                ("crates/a/tests/w/p.rs", Why::Reached),
            ]
        );
        assert!(after.get("crates/a/src/build/tests.rs").is_some());
        for left in [
            Why::Reached,
            Why::Target,
            Why::BesideLibrary,
            Why::Unindented(1),
            Why::Taken("t".to_owned()),
            Why::Unlicensed,
        ] {
            assert_ne!(
                Left {
                    path: "p".to_owned(),
                    why: left
                }
                .to_string(),
                ""
            );
        }
        let (back, _) = joined(&after);
        assert_eq!(back, before);
    }

    /// Verifies: REQ-CI-598. Technique: state-transition. Oracle: relation.
    #[test]
    fn a_folder_that_held_a_leaf_module_alone_is_joined_back_as_the_leaf() {
        // A leaf already a folder: split, it is joined back as `foo.rs`,
        // the one form the inverse cannot tell from a leaf split.
        let before = tree(&[
            ("crates/a/Cargo.toml", "[package]\n"),
            ("crates/a/src/f/mod.rs", LIB),
        ]);
        let (after, _, _) = split(&before);
        let (back, map) = joined(&after);
        assert_eq!(map.image("crates/a/src/f/mod.rs"), "crates/a/src/f.rs");
        assert!(back.get("crates/a/src/f.rs").is_some());
    }

    /// Verifies: REQ-CI-598. Technique: boundary. Oracle: specification.
    #[test]
    fn a_tests_file_written_by_hand_is_no_split_to_join() {
        let after = tree(&[
            ("crates/a/Cargo.toml", "[package]\n"),
            (
                "crates/a/src/lib.rs",
                "// SPDX-License-Identifier: Apache-2.0\n#[cfg(test)]\nmod tests;\n",
            ),
            ("crates/a/src/tests.rs", "// another header\n"),
            (
                "crates/a/src/b.rs",
                "// SPDX-License-Identifier: Apache-2.0\n#[cfg(test)]\nmod tests;\n",
            ),
        ]);
        let (back, map) = joined(&after);
        assert_eq!(back, after);
        assert!(map.is_empty());
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-CI-598. Technique: property. Oracle: relation.
        /// Any test module's body -- code, blank lines, strings across lines
        /// with any indentation, comments -- moved into its file and back
        /// is the file it was.
        #[test]
        fn a_module_split_and_joined_is_itself(
            lines in proptest::collection::vec(
                proptest::prop_oneof![
                    "[a-z();{}]{0,12}".prop_map(|code| format!("    {code}")),
                    proptest::strategy::Just(String::new()),
                    "[ a-z{}]{0,8}".prop_map(|text| format!("    const S: &str = \"x\n{text}\";")),
                    "[a-z ]{0,10}".prop_map(|text| format!("    // {text}")),
                ],
                0..12,
            ),
            leaf in proptest::bool::ANY,
        ) {
            let body = lines.iter().fold(String::new(), |body, line| body + line + "\n");
            let source = format!("// SPDX-License-Identifier: Apache-2.0\n\npub const ONE: u8 = 1;\n\n#[cfg(test)]\nmod tests {{\n{body}}}\n");
            let path = if leaf { "crates/a/src/b.rs" } else { "crates/a/src/lib.rs" };
            let before = tree(&[("crates/a/Cargo.toml", "[package]\n"), (path, &source)]);
            let (after, _, _) = split(&before);
            let (back, _) = joined(&after);
            proptest::prop_assert_eq!(back, before);
        }
    }

    /// Verifies: REQ-CI-598. Technique: partition. Oracle: specification.
    /// What a file names by `#[path]` or `include!` is reached from the
    /// directory of the file and from its folder, its `.` and `..`
    /// resolved, and so is what it reads by `include_str!` or
    /// `include_bytes!` -- itself too -- each with why it keeps its tests:
    /// compiled elsewhere before read; a Rust file that is no text names
    /// nothing.
    #[test]
    fn what_a_file_names_by_path_or_include_is_reached() {
        let mut files = Tree::new();
        files.insert(
            "crates/a/src/b.rs",
            Entry::file(
                "#[path = \"../c/./d.rs\"]\nmod d;\ninclude!(\"e.rs\");\nconst S: &str = include_str!(\"b.rs\");\nconst E: &[u8] = include_bytes!(\"e.rs\");\n",
            ),
        );
        files.insert("crates/a/src/f.rs", Entry::file(vec![0xff, 0xfe]));
        assert_eq!(
            reached(&files).into_iter().collect::<Vec<_>>(),
            [
                ("crates/a/c/d.rs".to_owned(), Why::Reached),
                ("crates/a/src/b.rs".to_owned(), Why::Read),
                ("crates/a/src/b/b.rs".to_owned(), Why::Read),
                ("crates/a/src/b/e.rs".to_owned(), Why::Reached),
                ("crates/a/src/c/d.rs".to_owned(), Why::Reached),
                ("crates/a/src/e.rs".to_owned(), Why::Reached),
            ]
        );
    }

    /// Verifies: REQ-CI-598. Technique: partition. Oracle: specification.
    /// A module whose test finds its marks in its own source, read by
    /// `include_str!`, keeps its tests in its file, said with why: split,
    /// the text it reads would hold no test.
    #[test]
    fn a_module_that_reads_its_own_source_keeps_its_tests() {
        let source = "// SPDX-License-Identifier: Apache-2.0\n\n//! B.\n\n// mark\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn it() {\n        assert!(include_str!(\"b.rs\").contains(\"// mark\"));\n    }\n}\n";
        let before = tree(&[
            ("crates/a/Cargo.toml", "[package]\n"),
            ("crates/a/src/b.rs", source),
        ]);
        let (after, _, left) = split(&before);
        assert_eq!(after, before);
        assert_eq!(
            left.iter().map(ToString::to_string).collect::<Vec<_>>(),
            ["crates/a/src/b.rs: a program reads its text by include_str! or include_bytes!"]
        );
    }

    /// Verifies: REQ-CI-598. Technique: partition. Oracle: specification.
    #[test]
    fn regressions_are_where_proptest_looks_for_them() {
        assert_eq!(
            regressions("crates/a/src/b/c.rs"),
            [
                "crates/a/src/b/c.proptest-regressions",
                "crates/a/proptest-regressions/b/c.txt"
            ]
        );
        assert_eq!(
            regressions("crates/a/src/lib.rs"),
            [
                "crates/a/src/lib.proptest-regressions",
                "crates/a/proptest-regressions/lib.txt"
            ]
        );
        assert_eq!(
            regressions("crates/a/tests/e.rs"),
            [
                "crates/a/tests/e.proptest-regressions",
                "crates/a/tests/e.proptest-regressions"
            ]
        );
    }
}
