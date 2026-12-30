// SPDX-License-Identifier: Apache-2.0

//! What one file of a crate's source reaches, read from its text: the
//! crate's top-level modules its paths go through, the modules whose types
//! it completes with an `impl`, the first names of its other paths -- the
//! crates it may name -- and the files it compiles in.
//!
//! A crate's top-level module is the unit an epoch is made of ([`crate::source`]):
//! `src/x.rs`, or every file of `src/x/`. Within a file a path reaches one
//! when it goes through the crate's top level:
//!
//! - `crate::x`, alone or in a group, `crate::{x, y::{self, Z}}`;
//! - `super::x` with as many `super`s as the file is deep, so that it
//!   names the top level (`super::x` from `src/a.rs`, `super::super::x`
//!   from `src/a/b.rs`) -- one inside an inline `mod` counts its depth too;
//! - in the crate's root, outside an inline `mod`, a path's first name,
//!   `x::y` or `self::x`, and every name of `use x::{...}`.
//!
//! `crate::*` reaches every module. **Not reached**: a module named in a
//! comment, the file's test module -- `#[cfg(test)] mod tests`, the last
//! item of the file (CONTRIBUTING.md §5d rule 29, held by the contract
//! stage), which no result of the build runs -- and a `mod x;` declaration
//! in the root, which calls nothing: it declares the file of a module, the
//! crate's module tree the reading of a crate follows ([`Reached::declared`]).
//!
//! **An `impl` reaches back.** A method or a trait's implementation written
//! in one module for a type of another is run by whoever reaches the type,
//! though nothing of theirs names the module the `impl` is in -- and a
//! trait's implementation by whoever calls the trait, on a type it may
//! never name. So an `impl` whose trait's path (not the types the trait is
//! generic over, as in `From<X>`) or whose type goes through another
//! module -- by its path, or by a name this file imports from it --
//! *completes* that module, and the module reaches this one.
//!
//! The reading is lexical, on the crate's own lexer of Rust's tokens, and
//! leans to counting too much: a name it cannot place counts where it might
//! reach. A path it misses is a module whose change keeps an epoch -- a
//! stale result -- and one it counts too many is one cold build.

use std::collections::{BTreeMap, BTreeSet};

use crate::tokens::{self, Token};

/// What one file reaches.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Reached {
    /// The names of the crate's top level its paths go through: a module,
    /// or an item of the root.
    pub top: BTreeSet<String>,
    /// Whether it goes through `crate::*`: every module.
    pub everything: bool,
    /// The names of the crate's top level whose types its `impl`s are
    /// for: the modules that reach this one back.
    pub completes: BTreeSet<String>,
    /// Whether an `impl` here is for a type it cannot place beside a glob
    /// of the crate's root (`use super::*` at the top of a module): a type
    /// of any module's, re-exported there, so every module reaches it back.
    pub completes_all: bool,
    /// The first names of its other paths -- `name::...`, `::name::...`,
    /// `use name;` and `extern crate name` -- among which are the crates
    /// it names, as its code spells them.
    pub leading: BTreeSet<String>,
    /// The files it compiles in, in its order.
    pub included: Vec<Included>,
    /// Of those, the ones `include!` compiles in as code, in its order, each
    /// with how many modules below the crate's root it stands -- the file's
    /// depth and the inline modules around it -- which its text is read at
    /// ([`crate::source`]).
    pub code: Vec<(usize, Included)>,
    /// The modules it declares with a file of their own, `mod name;`, in
    /// its order: the files of the crate's module tree beneath this one
    /// ([`crate::source`]). One behind `#[cfg(...)]` is declared all the
    /// same, so that its file is read whatever a build turns on.
    pub declared: Vec<Declared>,
    /// What each inline module of the crate's root reaches, by its name:
    /// a module of the top level as much as a file is, read apart from the
    /// root that holds it. Empty for any other file, whose inline modules
    /// are part of its own module.
    pub inline: BTreeMap<String, Reached>,
}

/// A module declared with a file of its own, `mod name;`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declared {
    /// The inline modules it is declared in, outermost first: `mod a {
    /// mod b; }` declares `b` within `a`, whose file is under `a/`.
    pub within: Vec<String>,
    /// Its name.
    pub name: String,
}

/// A file a source compiles in: `include_str!`, `include_bytes!` and
/// `include!` of a literal path; and `#[path = "..."]`, never followed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Included {
    /// A path relative to the directory of the file that names it.
    Beside(String),
    /// A path after the crate's directory, `concat!(env!("CARGO_MANIFEST_DIR"), "...")`.
    InCrate(String),
    /// A file the crate's build script writes, `concat!(env!("OUT_DIR"), ...)`:
    /// made of the build script and what it reads, which the crate's own
    /// files carry.
    Generated,
    /// An include of any other form, or a `#[path]` module, as written: a
    /// path no epoch follows.
    Unfollowed(String),
}

/// What the file `text`, `depth` modules below its crate's root -- 0 for
/// `src/lib.rs`, 1 for `src/a.rs` and `src/a/mod.rs`, 2 for `src/a/b.rs`
/// -- reaches.
///
/// `identifier`, where given, is the constant a module answers to -- the
/// modules' `ID` -- and a module the file names only through it is not
/// reached: naming it orders one module after another and runs none of the
/// other's code (an `after` list), and counting it would make every module
/// ordered after the package module one that installs packages (Q-082).
///
/// Total: any text is read, and what is not Rust reaches what its tokens
/// happen to say.
#[must_use]
pub fn read(text: &str, depth: usize, identifier: Option<&str>) -> Reached {
    let mut tokens = tokens::of(text);
    if let Some(at) = test_module(&tokens) {
        tokens.truncate(at);
    }
    let mut reading = Reading {
        tokens: &tokens,
        depth,
        inline: Vec::new(),
        braces: 0,
        reached: Reached::default(),
        imported: BTreeMap::new(),
        globbed: BTreeSet::new(),
        globbed_root: false,
        implemented: Vec::new(),
        macro_until: 0,
    };
    reading.read();
    let Reading {
        mut reached,
        imported,
        globbed,
        globbed_root,
        implemented,
        ..
    } = reading;
    for (inline, name) in implemented {
        let target = match inline {
            Some(inline) => reached.inline.entry(inline).or_default(),
            None => &mut reached,
        };
        // A name the file imports by name is that module's; one it cannot
        // place may be any module's it imports everything of.
        if let Some(modules) = imported.get(&name) {
            target.completes.extend(modules.iter().cloned());
        } else {
            target.completes.extend(globbed.iter().cloned());
            target.completes_all |= globbed_root;
        }
    }
    if let Some(identifier) = identifier {
        let named_only = |name: &String| only_by(&tokens, name, identifier);
        reached.top.retain(|name| !named_only(name));
        for inline in reached.inline.values_mut() {
            inline.top.retain(|name| !named_only(name));
        }
    }
    reached
}

/// Whether every path through `name` in `tokens` goes on to `identifier`
/// and ends there, and one does: `apt::ID`, and no `apt::install`. A name
/// imported under another -- `use crate::apt as packages` -- is used by
/// that other, unseen here, so it is never named only by its identifier.
fn only_by(tokens: &[Token<'_>], name: &str, identifier: &str) -> bool {
    let mut found = false;
    for (at, token) in tokens.iter().enumerate() {
        if *token != Token::Name(name) {
            continue;
        }
        match tokens.get(at + 1) {
            Some(Token::Name("as")) => return false,
            Some(Token::Separator) => {}
            _ => continue,
        }
        if tokens.get(at + 2) != Some(&Token::Name(identifier))
            || tokens.get(at + 3) == Some(&Token::Separator)
        {
            return false;
        }
        found = true;
    }
    found
}

/// Where the file's test module starts: `#[cfg(test)]`, any attributes
/// after it, and `mod tests`.
fn test_module(tokens: &[Token<'_>]) -> Option<usize> {
    const TEST_ONLY: [Token<'static>; 7] = [
        Token::Mark('#'),
        Token::Mark('['),
        Token::Name("cfg"),
        Token::Mark('('),
        Token::Name("test"),
        Token::Mark(')'),
        Token::Mark(']'),
    ];
    (0..tokens.len()).find(|&at| {
        if !tokens[at..].starts_with(&TEST_ONLY) {
            return false;
        }
        let mut after = at + TEST_ONLY.len();
        while tokens.get(after) == Some(&Token::Mark('#')) {
            after = closing(tokens, after + 1, '[', ']');
        }
        if tokens.get(after) == Some(&Token::Name("pub")) {
            after += 1;
            if tokens.get(after) == Some(&Token::Mark('(')) {
                after = closing(tokens, after, '(', ')');
            }
        }
        tokens.get(after) == Some(&Token::Name("mod"))
            && tokens.get(after + 1) == Some(&Token::Name("tests"))
    })
}

/// Past the bracket `open` at `at` and everything up to the one that
/// closes it: where the reading goes on, or the end.
fn closing(tokens: &[Token<'_>], at: usize, open: char, close: char) -> usize {
    if tokens.get(at) != Some(&Token::Mark(open)) {
        return at;
    }
    let mut depth = 0usize;
    for (offset, token) in tokens[at..].iter().enumerate() {
        if *token == Token::Mark(open) {
            depth += 1;
        } else if *token == Token::Mark(close) {
            depth -= 1;
            if depth == 0 {
                return at + offset + 1;
            }
        }
    }
    tokens.len()
}

/// A reading of one file's tokens.
struct Reading<'t, 'a> {
    tokens: &'t [Token<'a>],
    /// How deep the file is below the crate's root.
    depth: usize,
    /// The brace depth each inline `mod` the reading is inside opened at,
    /// and its name.
    inline: Vec<(usize, &'a str)>,
    /// How many braces are open.
    braces: usize,
    reached: Reached,
    /// What each name this file imports from the top level is a name of.
    imported: BTreeMap<String, BTreeSet<String>>,
    /// The top-level modules it imports everything of, `use crate::a::*`.
    globbed: BTreeSet<String>,
    /// Whether it imports everything of the crate's root, `use super::*`
    /// from a module at the top level or `use crate::*`.
    globbed_root: bool,
    /// The plain names an `impl`'s type is written with, placed by
    /// [`Reading::imported`] once the whole file is read, each with the
    /// root's inline module it is in.
    implemented: Vec<(Option<String>, String)>,
    /// Where the body of the `macro_rules!` the reading is in ends, 0
    /// outside one: a module declared there is declared where the macro is
    /// invoked, which no lexical reading knows.
    macro_until: usize,
}

impl<'a> Reading<'_, 'a> {
    /// How deep the reading is below the crate's root, inline modules
    /// counted.
    fn here(&self) -> usize {
        self.depth + self.inline.len()
    }

    /// The root's inline module the reading is in, if any.
    fn inline_unit(&self) -> Option<&'a str> {
        (self.depth == 0)
            .then(|| self.inline.first().map(|(_, name)| *name))
            .flatten()
    }

    /// What the reading is finding out: the file's, or the root's inline
    /// module's it is in.
    fn out(&mut self) -> &mut Reached {
        match self.inline_unit() {
            Some(name) => self.reached.inline.entry(name.to_owned()).or_default(),
            None => &mut self.reached,
        }
    }

    fn name(&self, at: usize) -> Option<&'a str> {
        match self.tokens.get(at) {
            Some(Token::Name(name)) => Some(name),
            _ => None,
        }
    }

    fn is(&self, at: usize, token: &Token<'_>) -> bool {
        self.tokens.get(at) == Some(token)
    }

    /// Whether the path at `at` continues one before it: `a::b`'s `b`.
    fn continues(&self, at: usize) -> bool {
        at > 0
            && self.tokens[at - 1] == Token::Separator
            && at > 1
            && matches!(self.tokens[at - 2], Token::Name(_) | Token::Mark('>' | ')'))
    }

    fn read(&mut self) {
        let mut at = 0;
        while at < self.tokens.len() {
            at = self.step(at);
        }
    }

    /// One token's worth of reading at `at`: where it goes on.
    fn step(&mut self, at: usize) -> usize {
        match self.tokens[at] {
            Token::Mark('{') => {
                self.braces += 1;
                at + 1
            }
            Token::Mark('}') => {
                self.braces = self.braces.saturating_sub(1);
                if self.inline.last().map(|(braces, _)| *braces) == Some(self.braces) {
                    self.inline.pop();
                }
                at + 1
            }
            Token::Mark('#') => self.attribute(at),
            Token::Name("mod") => self.module(at),
            Token::Name("macro_rules") if self.is(at + 1, &Token::Mark('!')) => {
                let (open, close) = match self.tokens.get(at + 3) {
                    Some(Token::Mark('[')) => ('[', ']'),
                    Some(Token::Mark('(')) => ('(', ')'),
                    _ => ('{', '}'),
                };
                self.macro_until = self
                    .macro_until
                    .max(closing(self.tokens, at + 3, open, close));
                self.path(at, "macro_rules")
            }
            Token::Name("use") => self.import(at),
            Token::Name("extern") if self.name(at + 1) == Some("crate") => {
                if let Some(name) = self.name(at + 2) {
                    self.out().leading.insert(name.to_owned());
                }
                at + 3
            }
            Token::Name("impl") if self.item_starts(at) => self.implementation(at),
            Token::Name(name @ ("include_str" | "include_bytes" | "include"))
                if self.is(at + 1, &Token::Mark('!')) =>
            {
                self.include(at + 2, name == "include")
            }
            Token::Name(name) if !self.continues(at) => self.path(at, name),
            _ => at + 1,
        }
    }

    /// `#[path = "..."]` at `at`, a file of the crate's no epoch follows:
    /// its own paths would be read at the depth of where it lies rather
    /// than of where it is declared, and one outside `src/` not at all; so
    /// it stops the build rather than be half read. So does a `path` that
    /// `#[cfg_attr(...)]` sets where a build turns it on, or a `cfg_attr`
    /// within it does, whose module's file is not where the epoch looks for
    /// it. Any other attribute is read as
    /// tokens.
    fn attribute(&mut self, at: usize) -> usize {
        if self.is(at + 1, &Token::Mark('['))
            && self.name(at + 2) == Some("path")
            && self.is(at + 3, &Token::Mark('='))
            && self.is(at + 5, &Token::Mark(']'))
            && let Some(Token::Text(path)) = self.tokens.get(at + 4)
        {
            self.out()
                .included
                .push(Included::Unfollowed(format!("#[path = \"{path}\"]")));
            return at + 5;
        }
        if self.is(at + 1, &Token::Mark('[')) && self.name(at + 2) == Some("cfg_attr") {
            let end = closing(self.tokens, at + 3, '(', ')');
            let arguments = &self.tokens[(at + 3).min(end)..end];
            let inside = match arguments {
                [Token::Mark('('), inside @ .., Token::Mark(')')]
                | [Token::Mark('('), inside @ ..] => inside,
                _ => &[],
            };
            if sets_path(inside) {
                let form = format!("#[{}]", written(&self.tokens[at + 2..end]));
                self.out().included.push(Included::Unfollowed(form));
                return end;
            }
        }
        at + 1
    }

    /// `mod name;`, which reaches nothing and declares the file of a
    /// module beneath, or `mod name {`, an inline module the reading is one
    /// deeper in. A module a macro declares with a file of its own --
    /// `mod $name;`, or any `mod name;` in a `macro_rules!` body -- has it
    /// where the macro is invoked, which no lexical reading knows: it stops
    /// the build as a `#[path]` module does.
    fn module(&mut self, at: usize) -> usize {
        if self.is(at + 1, &Token::Mark('$')) && self.is(at + 3, &Token::Mark(';')) {
            let form = format!("{} declared by a macro", written(&self.tokens[at..at + 4]));
            self.out().included.push(Included::Unfollowed(form));
            return at + 4;
        }
        let Some(name) = self.name(at + 1) else {
            return at + 1;
        };
        if self.is(at + 2, &Token::Mark('{')) {
            self.inline.push((self.braces, name));
            self.braces += 1;
        } else if self.is(at + 2, &Token::Mark(';')) && at < self.macro_until {
            let form = format!("mod {name} ; declared by a macro");
            self.out().included.push(Included::Unfollowed(form));
        } else if self.is(at + 2, &Token::Mark(';')) {
            let within = self
                .inline
                .iter()
                .map(|(_, inline)| (*inline).to_owned())
                .collect();
            self.reached.declared.push(Declared {
                within,
                name: name.to_owned(),
            });
        }
        at + 3
    }

    /// Whether an `impl` at `at` begins an item, rather than writing a
    /// type, as `-> impl Trait` does.
    fn item_starts(&self, at: usize) -> bool {
        at == 0
            || matches!(
                self.tokens[at - 1],
                Token::Mark('}' | ';' | ']' | '{') | Token::Name("unsafe" | "default")
            )
    }

    /// The path that starts at `at` with the name `first`. Where it goes
    /// on.
    fn path(&mut self, at: usize, first: &str) -> usize {
        let top = |reading: &Self, supers: usize| reading.here() == supers;
        match first {
            "crate" if self.is(at + 1, &Token::Separator) => self.top_level(at + 2),
            "self" if self.is(at + 1, &Token::Separator) && top(self, 0) => self.top_level(at + 2),
            "super" => {
                let mut supers = 0;
                let mut next = at;
                while self.name(next) == Some("super") && self.is(next + 1, &Token::Separator) {
                    supers += 1;
                    next += 2;
                }
                if supers > 0 && top(self, supers) {
                    self.top_level(next)
                } else {
                    next.max(at + 1)
                }
            }
            "crate" | "self" | "Self" => at + 1,
            name => {
                if self.is(at + 1, &Token::Separator) {
                    self.out().leading.insert(name.to_owned());
                    if top(self, 0) {
                        self.out().top.insert(name.to_owned());
                    }
                }
                at + 1
            }
        }
    }

    /// The top-level name, group or glob after `crate::` at `at`.
    fn top_level(&mut self, at: usize) -> usize {
        match self.tokens.get(at) {
            Some(Token::Name(name)) => {
                self.out().top.insert((*name).to_owned());
                at + 1
            }
            Some(Token::Mark('*')) => {
                self.out().everything = true;
                at + 1
            }
            Some(Token::Mark('{')) => {
                let end = closing(self.tokens, at, '{', '}');
                let inner = &self.tokens[at + 1..end];
                for item in items(inner.strip_suffix(&[Token::Mark('}')]).unwrap_or(inner)) {
                    match item.first() {
                        Some(Token::Name("self")) => {
                            self.out().top.insert("self".to_owned());
                        }
                        Some(Token::Name(name)) => {
                            self.out().top.insert((*name).to_owned());
                        }
                        Some(Token::Mark('*')) => self.out().everything = true,
                        _ => {}
                    }
                }
                at + 1
            }
            _ => at,
        }
    }

    /// A `use` at `at`: what it imports from the top level is noted with
    /// the module it comes from, and its paths are read as paths. Where it
    /// goes on: inside it, so that every path of it is read.
    fn import(&mut self, at: usize) -> usize {
        let end = self.tokens[at..]
            .iter()
            .position(|token| *token == Token::Mark(';'))
            .map_or(self.tokens.len(), |offset| at + offset);
        let tree = &self.tokens[at + 1..end];
        let tree = tree.strip_prefix(&[Token::Separator]).unwrap_or(tree);
        // `use name;` and `use name as other;`: a crate or a module named
        // whole.
        if let [Token::Name(name), rest @ ..] = tree
            && (rest.is_empty() || rest.first() == Some(&Token::Name("as")))
            && !matches!(*name, "crate" | "self" | "super")
        {
            self.out().leading.insert((*name).to_owned());
            if self.here() == 0 {
                self.out().top.insert((*name).to_owned());
            }
        }
        for (module, names, glob) in self.imports_of(tree) {
            let Some(module) = module else {
                self.globbed_root = true;
                continue;
            };
            if glob {
                self.globbed.insert(module.clone());
            }
            for name in names {
                self.imported
                    .entry(name)
                    .or_default()
                    .insert(module.clone());
            }
        }
        // `use {a::b, c};`: each item's first name leads a path.
        if let [Token::Mark('{'), inner @ ..] = tree {
            for item in items(inner.strip_suffix(&[Token::Mark('}')]).unwrap_or(inner)) {
                if let Some(Token::Name(name)) = item.first() {
                    self.out().leading.insert((*name).to_owned());
                    if self.here() == 0 {
                        self.out().top.insert((*name).to_owned());
                    }
                }
            }
        }
        at + 1
    }

    /// Each top-level module a `use` tree imports from, with every name it
    /// imports from there -- the module's own among them -- and whether it
    /// imports everything of it (a `*` in its part of the tree); `None` for
    /// a glob of the crate's root itself.
    fn imports_of(&self, tree: &[Token<'a>]) -> Vec<(Option<String>, BTreeSet<String>, bool)> {
        let mut at = 0;
        let mut supers = 0;
        match tree.first() {
            Some(Token::Name("crate")) => at = 2,
            Some(Token::Name("self")) if self.here() == 0 => at = 2,
            Some(Token::Name("super")) => {
                while tree.get(at) == Some(&Token::Name("super"))
                    && tree.get(at + 1) == Some(&Token::Separator)
                {
                    supers += 1;
                    at += 2;
                }
                if supers != self.here() {
                    return Vec::new();
                }
            }
            Some(Token::Name(_)) if self.here() == 0 => {}
            _ => return Vec::new(),
        }
        let rest = tree.get(at..).unwrap_or_default();
        let groups: Vec<&[Token<'a>]> = match rest {
            [Token::Mark('{'), inner @ ..] => {
                items(inner.strip_suffix(&[Token::Mark('}')]).unwrap_or(inner))
            }
            _ => vec![rest],
        };
        groups
            .into_iter()
            .filter_map(|item| {
                let module = match item.first() {
                    Some(Token::Name(module)) => *module,
                    Some(Token::Mark('*')) => return Some((None, BTreeSet::new(), true)),
                    _ => return None,
                };
                let names = item
                    .iter()
                    .filter_map(|token| match token {
                        Token::Name(name) if !matches!(*name, "self" | "as" | "super") => {
                            Some((*name).to_owned())
                        }
                        _ => None,
                    })
                    .collect();
                let glob = item.contains(&Token::Mark('*'));
                Some((Some(module.to_owned()), names, glob))
            })
            .collect()
    }

    /// An `impl` at `at`: the modules its trait's path and its type go
    /// through are completed by this file. Where it goes on: after `impl`, so that the paths of
    /// its header are read as paths too.
    fn implementation(&mut self, at: usize) -> usize {
        let mut depth = 0usize;
        let mut end = self.tokens.len();
        for (offset, token) in self.tokens[at + 1..].iter().enumerate() {
            match token {
                Token::Mark('<' | '(' | '[') => depth += 1,
                Token::Mark('>' | ')' | ']') => depth = depth.saturating_sub(1),
                Token::Mark('{' | ';') if depth == 0 => {
                    end = at + 1 + offset;
                    break;
                }
                _ => {}
            }
        }
        let mut header = &self.tokens[at + 1..end];
        if header.first() == Some(&Token::Mark('<')) {
            let mut depth = 0usize;
            let generics = header
                .iter()
                .position(|token| {
                    match token {
                        Token::Mark('<') => depth += 1,
                        Token::Mark('>') => depth = depth.saturating_sub(1),
                        _ => {}
                    }
                    depth == 0
                })
                .map_or(header.len(), |last| last + 1);
            header = &header[generics..];
        }
        let mut depth = 0usize;
        let mut cut = header.len();
        let mut implemented = 0;
        for (offset, token) in header.iter().enumerate() {
            match token {
                Token::Mark('<' | '(' | '[') => depth += 1,
                Token::Mark('>' | ')' | ']') => depth = depth.saturating_sub(1),
                Token::Name("where") if depth == 0 => {
                    cut = offset;
                    break;
                }
                Token::Name("for")
                    if depth == 0 && header.get(offset + 1) != Some(&Token::Mark('<')) =>
                {
                    implemented = offset + 1;
                }
                _ => {}
            }
        }
        // The trait, by its path alone: its generic arguments -- the `X` of
        // `From<X>` -- are types it is implemented over, which nobody calls
        // the implementation through.
        let named = &header[..implemented.saturating_sub(1)];
        let trait_path = named
            .iter()
            .position(|token| *token == Token::Mark('<'))
            .map_or(named, |generics| &named[..generics]);
        for own in [trait_path, &header[implemented.min(cut)..cut]] {
            let mut offset = 0;
            while offset < own.len() {
                offset = self.completed(own, offset);
            }
        }
        at + 1
    }

    /// The path at `offset` of an `impl`'s type `own`: the module it goes
    /// through is completed. Where it goes on.
    fn completed(&mut self, own: &[Token<'a>], offset: usize) -> usize {
        let continued = offset > 0 && own[offset - 1] == Token::Separator;
        match own.get(offset) {
            Some(Token::Name("crate")) if own.get(offset + 1) == Some(&Token::Separator) => {
                if let Some(Token::Name(module)) = own.get(offset + 2) {
                    self.out().completes.insert((*module).to_owned());
                }
                offset + 3
            }
            Some(Token::Name("super")) => {
                let mut supers = 0;
                let mut next = offset;
                while own.get(next) == Some(&Token::Name("super"))
                    && own.get(next + 1) == Some(&Token::Separator)
                {
                    supers += 1;
                    next += 2;
                }
                if supers == self.here()
                    && let Some(Token::Name(module)) = own.get(next)
                {
                    self.out().completes.insert((*module).to_owned());
                }
                next.max(offset + 1)
            }
            Some(Token::Name(name)) if !continued => {
                if self.here() == 0 {
                    self.out().completes.insert((*name).to_owned());
                }
                let inline = self.inline_unit().map(str::to_owned);
                self.implemented.push((inline, (*name).to_owned()));
                offset + 1
            }
            _ => offset + 1,
        }
    }

    /// An include's arguments at `at`, after `!`, in any of a macro's three
    /// delimiters; `code` where `include!` compiles the file in as code.
    fn include(&mut self, at: usize, code: bool) -> usize {
        let (open, close) = match self.tokens.get(at) {
            Some(Token::Mark('[')) => ('[', ']'),
            Some(Token::Mark('{')) => ('{', '}'),
            _ => ('(', ')'),
        };
        let arguments =
            &self.tokens[at.min(self.tokens.len())..closing(self.tokens, at, open, close)];
        let inner = arguments
            .strip_prefix(&[Token::Mark(open)])
            .and_then(|inner| inner.strip_suffix(&[Token::Mark(close)]))
            .unwrap_or_default();
        let included = match inner {
            [Token::Text(path)] | [Token::Text(path), Token::Mark(',')] => {
                Included::Beside((*path).to_owned())
            }
            [
                Token::Name("concat"),
                Token::Mark('!'),
                Token::Mark('('),
                Token::Name("env"),
                Token::Mark('!'),
                Token::Mark('('),
                Token::Text(variable),
                Token::Mark(')'),
                rest @ ..,
            ] => match (*variable, rest) {
                ("OUT_DIR", _) => Included::Generated,
                ("CARGO_MANIFEST_DIR", [Token::Mark(','), Token::Text(path), Token::Mark(')')]) => {
                    Included::InCrate((*path).to_owned())
                }
                _ => Included::Unfollowed(written(inner)),
            },
            [
                Token::Name("concat"),
                Token::Mark('!'),
                Token::Mark('('),
                pieces @ ..,
                Token::Mark(')'),
            ] => spelled(pieces)
                .map_or_else(|| Included::Unfollowed(written(inner)), Included::Beside),
            _ => Included::Unfollowed(written(inner)),
        };
        if code {
            let here = self.here();
            self.out().code.push((here, included.clone()));
        }
        self.out().included.push(included);
        at + 1
    }
}

/// The path `concat!` makes of `pieces` -- its arguments, each a literal or
/// a reverse-domain name of atomos's namespace,
/// `atomos_namespace::reverse_domain!` of literals, as the project names a
/// Varlink interface's file once (decision 0319) -- where every piece is one
/// of the two; none where any is of another form, whose include no epoch
/// follows.
fn spelled(pieces: &[Token<'_>]) -> Option<String> {
    let mut path = String::new();
    for piece in items(pieces) {
        match piece {
            [Token::Text(text)] => path.push_str(text),
            [
                Token::Name("atomos_namespace"),
                Token::Separator,
                Token::Name("reverse_domain"),
                Token::Mark('!'),
                Token::Mark('('),
                parts @ ..,
                Token::Mark(')'),
            ] => {
                path.push_str(atomos_namespace::REVERSE_DOMAIN);
                for part in items(parts) {
                    let [Token::Text(part)] = part else {
                        return None;
                    };
                    path.push('.');
                    path.push_str(part);
                }
            }
            _ => return None,
        }
    }
    Some(path)
}

/// Whether the arguments of a `cfg_attr`, `arguments`, set a `path` where
/// a build turns them on: one of those after its condition, or one a
/// `cfg_attr` among them sets in turn -- never a `path` an argument of
/// another attribute's holds, `doc(path = "...")`.
fn sets_path(arguments: &[Token<'_>]) -> bool {
    items(arguments).iter().skip(1).any(|item| match item {
        [Token::Name("path"), Token::Mark('='), ..] => true,
        [
            Token::Name("cfg_attr"),
            Token::Mark('('),
            inside @ ..,
            Token::Mark(')'),
        ] => sets_path(inside),
        _ => false,
    })
}

/// The items of a group's inside, split at its commas outside any nested
/// group or bracket.
fn items<'t, 'a>(inside: &'t [Token<'a>]) -> Vec<&'t [Token<'a>]> {
    let mut found = Vec::new();
    let (mut depth, mut start) = (0usize, 0);
    for (at, token) in inside.iter().enumerate() {
        match token {
            Token::Mark('{' | '(' | '[' | '<') => depth += 1,
            Token::Mark('}' | ')' | ']' | '>') => depth = depth.saturating_sub(1),
            Token::Mark(',') if depth == 0 => {
                found.push(&inside[start..at]);
                start = at + 1;
            }
            _ => {}
        }
    }
    found.push(&inside[start..]);
    found.retain(|item| !item.is_empty());
    found
}

/// Tokens as a person reads them, for an include no epoch can follow.
fn written(tokens: &[Token<'_>]) -> String {
    tokens
        .iter()
        .map(|token| match token {
            Token::Name(name) => (*name).to_owned(),
            Token::Separator => "::".to_owned(),
            Token::Arrow => "->".to_owned(),
            Token::Text(text) => format!("{text:?}"),
            Token::Lifetime => "'_".to_owned(),
            Token::Value => "_".to_owned(),
            Token::Mark(mark) => mark.to_string(),
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::{any, proptest};

    use super::{Declared, Included, Reached, read};

    /// Names as a set, for a comparison that reads.
    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    #[test]
    fn a_path_through_the_crate_reaches_each_module_it_names_and_a_comment_none() {
        // Technique: equivalence classes of the Rust Reference's paths
        // (`crate::`, groups at every level, globs); oracle: the Reference's
        // name resolution -- each group item names a module of the top level.
        let reached = read(
            "// crate::firewall in a comment\n\
             /* crate::hidden */\n\
             use crate::{apt, networkmanager::{self, X}};\n\
             fn f() { let u = \"http://x\"; crate::keys::derive(); apt::go(); }\n",
            1,
            None,
        );
        assert_eq!(reached.top, set(&["apt", "keys", "networkmanager"]));
        assert!(!reached.everything);
        assert!(read("use crate::*;", 1, None).everything);
        assert!(read("use crate::{a, *};", 1, None).everything);
        assert_eq!(
            read("use crate::{self, a};", 1, None).top,
            set(&["a", "self"])
        );
        assert_eq!(read("use crate::{1, a};", 1, None).top, set(&["a"]));
        // A group the source ends inside names what it has.
        assert_eq!(
            read("use crate::{apt, networkmanager", 1, None).top,
            set(&["apt", "networkmanager"])
        );
        assert_eq!(read("crate::", 1, None), Reached::default());
    }

    #[test]
    fn super_reaches_the_top_level_from_as_deep_as_the_file_is() {
        // Technique: boundary values of depth -- one `super` too few stays
        // inside the module, as many as the file is deep reaches the top;
        // oracle: the Reference's `super` (the parent module).
        assert_eq!(read("use super::index;", 1, None).top, set(&["index"]));
        assert!(read("use super::kept;", 2, None).top.is_empty());
        assert_eq!(
            read("use super::super::index;", 2, None).top,
            set(&["index"])
        );
        assert_eq!(
            read("use super::super::{a, b};", 2, None).top,
            set(&["a", "b"])
        );
        // An inline module is one deeper.
        assert_eq!(
            read("mod inner { use super::super::x; }", 1, None).top,
            set(&["x"])
        );
        assert!(read("mod inner { use super::x; }", 1, None).top.is_empty());
        // `super` that is no path, as `pub(super)` writes it, reaches nothing.
        assert!(
            read("pub(super) fn f() {} pub(crate) mod m;", 1, None)
                .top
                .is_empty()
        );
    }

    #[test]
    fn the_root_reaches_by_its_paths_and_declares_its_modules_without_reaching_them() {
        // Technique: decision table of the root's items; oracle: the
        // Reference -- `mod x;` declares, a path through `x` uses.
        let reached = read(
            "pub mod a;\nmod b;\npub use c::Thing;\nuse self::d::E;\nfn f() { g::h(); }\n\
             mod inline { use super::i; fn j() { k::l(); } }\n",
            0,
            None,
        );
        assert_eq!(reached.top, set(&["c", "d", "g"]));
        let inline = &reached.inline["inline"];
        assert_eq!(inline.top, set(&["i"]));
        assert_eq!(inline.leading, set(&["k"]));
        assert!(!reached.leading.contains("k"));
        // Each import of the root's names the module it comes from.
        assert_eq!(
            read("use m;\nuse {n::o, p, ::q};\nmod;", 0, None).top,
            set(&["m", "n", "p"])
        );
        // An inline module of the root completes what its `impl`s are for,
        // by the root's imports.
        let completing = read("use crate::x::Y;\nmod gen { impl T for Y {} }", 0, None);
        assert_eq!(completing.inline["gen"].completes, set(&["x"]));
        assert!(completing.completes.is_empty());
        // Deeper, a path's first name is no module of the top level.
        assert!(read("fn f() { g::h(); }", 1, None).top.is_empty());
    }

    /// Verifies: REQ-BUILD-260.
    #[test]
    fn each_module_declared_with_a_file_of_its_own_is_named_by_its_path() {
        // Technique: equivalence classes of a module's declaration (a file
        // of its own, inline, nested inline, behind `cfg`, the test module,
        // no name); oracle: the Reference's modules -- `mod x;` loads a
        // file, `mod x { ... }` does not, and the file of `mod y;` inside
        // `mod x { ... }` is under `x/`.
        let reached = read(
            "pub mod a;\n#[cfg(feature = \"f\")]\npub(crate) mod b;\n\
             mod inline {\n    mod c;\n    mod deeper { mod d; }\n    fn f() {}\n}\nmod e;\nmod;\n\
             #[cfg(test)]\nmod tests;\n",
            0,
            None,
        );
        let declared = |within: &[&str], name: &str| Declared {
            within: within.iter().map(|inline| (*inline).to_owned()).collect(),
            name: name.to_owned(),
        };
        assert_eq!(
            reached.declared,
            [
                declared(&[], "a"),
                declared(&[], "b"),
                declared(&["inline"], "c"),
                declared(&["inline", "deeper"], "d"),
                declared(&[], "e"),
            ]
        );
        // Declared in a file below the root: the same, from there.
        assert_eq!(read("mod x;", 1, None).declared, [declared(&[], "x")]);
        assert_eq!(read("mod x {}", 1, None).declared, Vec::new());
    }

    #[test]
    fn the_test_module_is_left_out_and_so_is_nothing_before_it() {
        // Technique: example-based against CONTRIBUTING.md 5d rule 29 (the
        // test module is the file's last item); oracle: the rule.
        let reached = read(
            "#[cfg(test)]\nfn only_for_tests() { crate::a::b(); }\n\
             #[cfg(test)]\n#[expect(clippy::x, reason = \"y\")]\npub(crate) mod tests {\n    use crate::z;\n}\n",
            1,
            None,
        );
        assert_eq!(reached.top, set(&["a"]));
        assert!(
            read("#[cfg(test)] mod other { use crate::z; }", 1, None)
                .top
                .contains("z")
        );
        assert!(
            read("#[cfg(test)] pub mod tests { use crate::z; }", 1, None)
                .top
                .is_empty()
        );
        assert!(
            read("#[cfg(test)] #! mod tests { use crate::z; }", 1, None)
                .top
                .contains("z")
        );
    }

    #[test]
    fn an_impl_for_another_module_s_type_is_reached_from_that_module() {
        // Technique: equivalence classes of an `impl`'s header -- inherent,
        // a trait for an imported type, a trait for its own type, generics,
        // `where`, higher-ranked bounds, a qualifier before `impl` (`default`;
        // `unsafe`, its class, is a word the contract stage keeps out of the
        // crate) -- and `impl Trait` in a type, which is no item; oracle:
        // the Reference's coherence (an `impl` may live
        // in any module of the crate that owns the type or the trait, and
        // is run by whoever calls through either -- never through a type
        // the trait is generic over).
        let reached = read(
            "use crate::build::{Prepared, Other};\nuse crate::progress::Progress;\n\
             impl crate::pool::Fetcher for Taken<'_> {}\n\
             impl crate::store::Kept { fn more(&self) {} }\n\
             impl Progress for Watch {}\n\
             impl<T: Fn(&str) -> u8> From<T> for Prepared where T: for<'a> Fn(&'a str) {}\n\
             impl From<crate::failure::Failed> for Watch {}\n\
             default impl Send for super::moment::Moment {}\n\
             fn made() -> impl Iterator<Item = crate::index::Entry> { todo!() }\n\
             #[derive(Debug)] impl<T> Local for T {}\n",
            1,
            None,
        );
        assert_eq!(
            reached.completes,
            set(&["build", "moment", "pool", "progress", "store"])
        );
        assert!(reached.top.contains("index"));
        assert!(reached.top.contains("failure"));
        // At the root, an `impl` for a module's type completes it.
        assert_eq!(read("impl x::Y {}", 0, None).completes, set(&["x"]));
        assert_eq!(
            read("impl super::super::y::Z {}", 2, None).completes,
            set(&["y"])
        );
        assert!(read("impl super::Z {}", 2, None).completes.is_empty());
        assert!(read("impl X", 1, None).completes.is_empty());
        assert!(read("impl crate:: {}", 1, None).completes.is_empty());
    }

    #[test]
    fn an_impl_for_a_type_a_glob_may_have_brought_in_completes_the_glob_s_source() {
        // Technique: equivalence classes of a glob import -- of a module, of
        // a module inside a group, of the root -- and of the `impl`'s name,
        // placed by name or not; oracle: the module documentation's rule
        // that a name the reading cannot place counts where it might reach.
        let glob = read(
            "use crate::a::*;\nuse crate::{b::{x, *}, c::Named};\n\
             impl Thing { fn more(&self) {} }\nimpl Named {}\n",
            1,
            None,
        );
        assert_eq!(glob.completes, set(&["a", "b", "c"]));
        assert!(!glob.completes_all);
        // Placed by name, it completes its own module and no glob's.
        let placed = read(
            "use crate::a::*;\nuse crate::c::Named;\nimpl Named {}\n",
            1,
            None,
        );
        assert_eq!(placed.completes, set(&["c"]));
        // A glob of the root: the type may be any module's.
        for root in [
            "use super::*;\nimpl Thing {}\n",
            "use crate::*;\nimpl Thing {}\n",
        ] {
            let everything = read(root, 1, None);
            assert!(everything.completes_all, "{root}");
            assert!(everything.completes.is_empty(), "{root}");
        }
        // In an inline module of the root, for that module alone.
        let inline = read("mod gen { use super::x::*; impl Thing {} }", 0, None);
        assert_eq!(inline.inline["gen"].completes, set(&["x"]));
        assert!(inline.completes.is_empty());
        // A glob of the module the file is in is no other module's.
        assert!(
            read("mod inner { use super::*; impl Thing {} }", 1, None)
                .completes
                .is_empty()
        );
    }

    #[test]
    fn a_module_named_only_by_its_identifier_is_not_reached() {
        // Technique: decision table (named by `ID` alone, by a call too, by
        // a longer name ending in the module's, imported under another
        // name); oracle: Q-082's rule that
        // an `after` list orders and runs nothing.
        let after = "use crate::apt;\nfn after() -> &[&str] { &[crate::apt::ID, apt::ID] }\n";
        assert!(read(after, 1, Some("ID")).top.is_empty());
        assert_eq!(read(after, 1, None).top, set(&["apt"]));
        let called = "use crate::apt;\nfn a() { apt::install(); }\nconst B: &str = apt::ID;\n";
        assert_eq!(read(called, 1, Some("ID")).top, set(&["apt"]));
        let longer = "use crate::apt;\nfn a() { myapt::install(); }\nconst B: &str = apt::ID;\n";
        assert!(read(longer, 1, Some("ID")).top.is_empty());
        let deeper = "fn a() -> &str { crate::apt::ID::deeper }";
        assert_eq!(read(deeper, 1, Some("ID")).top, set(&["apt"]));
        let inline = "mod epochs { use super::apt; const A: &str = apt::ID; }";
        assert!(read(inline, 0, Some("ID")).inline["epochs"].top.is_empty());
        let renamed = "use crate::apt as packages;\nfn a() { packages::install(); }\nconst B: &str = apt::ID;\n";
        assert_eq!(read(renamed, 1, Some("ID")).top, set(&["apt"]));
        let grouped = "use crate::{apt as packages};\nfn a() { packages::install(); }\n";
        assert_eq!(read(grouped, 1, Some("ID")).top, set(&["apt"]));
    }

    /// Verifies: REQ-BUILD-260, REQ-BUILD-262.
    #[test]
    fn each_include_is_followed_where_it_can_be_and_named_where_it_cannot() {
        // Technique: equivalence classes of std's include macros and the
        // `path` attribute; oracle: their documented argument forms.
        let reached = read(
            "const A: &str = include_str!(\"../data/a\");\n\
             const B: &[u8] = include_bytes!(\n    \"../../docs/b.md\",\n);\n\
             mod c { include!(concat!(env!(\"OUT_DIR\"), \"/c.rs\")); }\n\
             const D: &str = include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/data/d\"));\n\
             #[path = \"e.rs\"] mod e;\n\
             const F: &str = include_str!(concat!(env!(\"HOME\"), \"/f\"));\n\
             const G: &str = include_str!($path);\n",
            1,
            None,
        );
        assert_eq!(
            reached.included,
            [
                Included::Beside("../data/a".to_owned()),
                Included::Beside("../../docs/b.md".to_owned()),
                Included::Generated,
                Included::InCrate("/data/d".to_owned()),
                Included::Unfollowed("#[path = \"e.rs\"]".to_owned()),
                Included::Unfollowed("concat ! ( env ! ( \"HOME\" ) , \"/f\" )".to_owned()),
                Included::Unfollowed("$ path".to_owned()),
            ]
        );
        // A Varlink interface's file, named as the project names it once:
        // concat! of literals and atomos_namespace::reverse_domain! of
        // literals, and of no other macro.
        let namespaced = format!(
            "../data/{}.Scanner.varlink",
            atomos_namespace::REVERSE_DOMAIN
        );
        assert_eq!(
            read(
                "const S: &str = include_str!(concat!(\"../data/\", \
                 atomos_namespace::reverse_domain!(\"Scanner\"), \".varlink\"));\n\
                 const P: &str = include_str!(concat!(\"x/\", \"y\"));\n\
                 const N: &str = include_str!(concat!(\"x/\", atomos_namespace::reverse_domain!()));\n\
                 const Q: &str = include_str!(concat!(\"x/\", other::reverse_domain!(\"A\")));\n\
                 const R: &str = include_str!(concat!(\"x/\", atomos_namespace::name!(\"A\")));\n\
                 const T: &str = include_str!(concat!(\"x/\", atomos_namespace::reverse_domain!(B)));\n",
                1,
                None,
            )
            .included,
            [
                Included::Beside(namespaced),
                Included::Beside("x/y".to_owned()),
                Included::Beside(format!("x/{}", atomos_namespace::REVERSE_DOMAIN)),
                Included::Unfollowed(
                    "concat ! ( \"x/\" , other :: reverse_domain ! ( \"A\" ) )".to_owned()
                ),
                Included::Unfollowed(
                    "concat ! ( \"x/\" , atomos_namespace :: name ! ( \"A\" ) )".to_owned()
                ),
                Included::Unfollowed(
                    "concat ! ( \"x/\" , atomos_namespace :: reverse_domain ! ( B ) )".to_owned()
                ),
            ]
        );
        let written = read("include!(r#x -> 'a '1' 0 a::b);", 1, None).included;
        assert_eq!(
            written,
            [Included::Unfollowed("x -> '_ _ _ a :: b".to_owned())]
        );
        // A macro's other two delimiters.
        assert_eq!(
            read("include_str![\"x\"]; include_bytes!{\"y\"}", 1, None).included,
            [
                Included::Beside("x".to_owned()),
                Included::Beside("y".to_owned())
            ]
        );
        assert_eq!(read("#[path]", 1, None).included, []);
        // A path the text ends inside is no path yet.
        assert_eq!(read("#[path = \"e.rs", 1, None).included, []);
        // What `include!` compiles in as code, apart from what the other
        // two read as text or bytes.
        assert_eq!(
            read(
                "include!(\"a.rs\");\nconst B: &str = include_str!(\"b.rs\");\n",
                1,
                None
            )
            .code,
            [(1, Included::Beside("a.rs".to_owned()))]
        );
        // Inside an inline module, one deeper: as deep as its text stands.
        assert_eq!(
            read("mod a { mod b { include!(\"c.rs\"); } }", 0, None).inline["a"].code,
            [(2, Included::Beside("c.rs".to_owned()))]
        );
    }

    /// Verifies: REQ-BUILD-262.
    #[test]
    fn a_module_a_conditional_attribute_or_a_macro_places_is_named_where_it_cannot_be_followed() {
        // Technique: equivalence classes of a module whose file rustc looks
        // for elsewhere than its declaration: a `path` a `cfg_attr` sets,
        // at its level or in a `cfg_attr` within, and a module a macro
        // declares, in each of a macro's delimiters; oracle: the
        // Reference's `cfg_attr`, `path` and macros by example.
        // A `path` a `cfg_attr` sets where a build turns it on, and nothing
        // else it sets.
        assert_eq!(
            read(
                "#[cfg_attr(unix, path = \"u.rs\")] mod u;\n\
                 #[cfg_attr(test, derive(Debug))] struct S;\n\
                 #[cfg_attr(test, doc(path = \"x\"))] struct T;\n#[cfg_attr(unix",
                1,
                None
            )
            .included,
            [Included::Unfollowed(
                "#[cfg_attr ( unix , path = \"u.rs\" )]".to_owned()
            )]
        );
        // A module a macro declares with a file of its own, by its input or
        // in its body, and a `path` a `cfg_attr` within a `cfg_attr` sets;
        // not an inline module a macro declares, a module declared after
        // the macro, nor a `cfg_attr` whose condition alone says `path`.
        let reached = read(
            "macro_rules! unit { ($m:ident) => { mod $m; mod fixed; mod inline {} }; }\n\
             unit!(codec);\nmod after;\n\
             #[cfg_attr(a, cfg_attr(b, path = \"x.rs\"))] mod x;\n\
             #[cfg_attr(path = \"p\", doc = \"d\")] mod y;\n",
            1,
            None,
        );
        assert_eq!(
            reached.included,
            [
                Included::Unfollowed("mod $ m ; declared by a macro".to_owned()),
                Included::Unfollowed("mod fixed ; declared by a macro".to_owned()),
                Included::Unfollowed(
                    "#[cfg_attr ( a , cfg_attr ( b , path = \"x.rs\" ) )]".to_owned()
                ),
            ]
        );
        let names: Vec<&str> = reached
            .declared
            .iter()
            .map(|declared| declared.name.as_str())
            .collect();
        assert_eq!(names, ["after", "x", "y"]);
        // A macro's body in either other delimiter, to its end alone.
        let reached = read(
            "macro_rules! p ( () => { mod q; } );\nmacro_rules! r [ () => { mod s; } ];\nmod t;\n",
            1,
            None,
        );
        assert_eq!(
            reached.included,
            [
                Included::Unfollowed("mod q ; declared by a macro".to_owned()),
                Included::Unfollowed("mod s ; declared by a macro".to_owned()),
            ]
        );
        assert_eq!(reached.declared.len(), 1);
    }

    #[test]
    fn the_first_names_of_other_paths_are_the_crates_a_file_may_name() {
        // Technique: equivalence classes of how a crate is named; oracle:
        // the Reference's extern prelude (`name::`, `::name::`, `use name`,
        // `extern crate`).
        let reached = read(
            "use serde::Deserialize;\nuse thiserror;\nuse hex as h;\nextern crate zstd;\n\
             fn f() { ::openssl::sha::sha256(b\"\"); a::b::c(); <X as Y>::z(); }\n",
            1,
            None,
        );
        assert_eq!(
            reached.leading,
            set(&["a", "hex", "openssl", "serde", "thiserror", "zstd"])
        );
        assert!(reached.top.is_empty());
        assert_eq!(read("extern crate;", 1, None).leading, set(&[]));
        let grouped = read("use {serde::Deserialize, hex};", 1, None);
        assert_eq!(grouped.leading, set(&["hex", "serde"]));
        assert!(grouped.top.is_empty());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_text_is_read(text in any::<String>(), depth in 0usize..4) {
            // Technique: property-based; oracle: totality -- the reading
            // returns for every input, and every name it reaches by
            // `crate::` is one of the text's.
            let reached = read(&text, depth, Some("ID"));
            for name in reached.top.iter().chain(&reached.completes) {
                proptest::prop_assert!(name == "self" || text.contains(name.as_str()));
            }
        }
    }
}
