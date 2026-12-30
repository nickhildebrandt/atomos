// SPDX-License-Identifier: Apache-2.0

//! Which functions of the owner table a method called on a value by its
//! name may be. Clippy resolves the value's type and a syntax tree does
//! not, so a lift's call `.read()` is read as every `method` row's of a
//! type's or a trait's function of that name ([`super::lifted`]) -- but
//! two, which no such call resolves to, as the compiler resolves it:
//!
//! - a function of a crate of the workspace that takes no receiver: the
//!   crate defines the row's type (a `struct`, an `enum`, a `union` or a
//!   `trait` of its name, or an inherent `impl` of it, which only its own
//!   crate may write) and functions of the row's function's name, and
//!   none takes `self` (`ErrorName::read(text)`, a parser, §5d rule 17), so
//!   it is called by its path alone. A type the crate exports again from
//!   another, which it does not define, is no such type. The crate is read
//!   as its tokens: a function a macro of the crate defines under a name
//!   the macro is handed, or a derive or an attribute macro makes, is not
//!   seen, so a crate that defines its function so -- with a receiver,
//!   beside one without -- is read as defining none with one;
//! - a row that resolves only where its crate is depended on
//!   (`where-depended`, Clippy's `allow-invalid`), in a file of a crate of
//!   the workspace whose packages in the workspace's lock -- the crate's
//!   own, and every package it depends on, directly or not, of every kind
//!   -- do not hold the row's crate, where the lock holds it: no value of
//!   its types reaches that crate, and Clippy refuses it nowhere there. A
//!   member's dev-dependencies are its own tests', no dependent's. A file
//!   of no crate (a fuzz target's) or of a crate the lock holds no path
//!   package of, a tree whose lock cannot be read and a row's crate the
//!   lock names no package by hold every crate.

use std::collections::{BTreeMap, BTreeSet};

use super::{ID, Kind, Row, Table};
use crate::Tree;
use crate::cargo_lock::Graph;
use crate::flat::{Delimiter, Stream, Token};
use crate::syntax::{self, is_punct};

/// The workspace's lock.
pub(super) const LOCK: &str = "Cargo.lock";

/// What a method called on a value may be, of a tree's rows.
#[derive(Debug, Default)]
pub(super) struct Callable {
    /// The functions of each crate of the workspace, by its word, that
    /// take no receiver wherever the crate defines their names:
    /// `atomos_dbus`'s `read`.
    receiverless: BTreeMap<String, BTreeSet<String>>,
    /// The types each crate of the workspace defines, by its word:
    /// `atomos_dbus`'s `ErrorName`.
    types: BTreeMap<String, BTreeSet<String>>,
    /// The workspace's lock; none where the tree's cannot be read.
    graph: Option<Graph>,
    /// The words of the packages the lock holds.
    known: BTreeSet<String>,
    /// Each member's dev-dependencies that are none of its other
    /// dependencies, by the packages' names: its own tests', which no
    /// dependent's code holds.
    tests_alone: BTreeMap<String, BTreeSet<String>>,
}

impl Callable {
    /// What a method called on a value may be of `table`'s rows in
    /// `tree`: the functions and types of its crates read, its members'
    /// manifests and its lock.
    pub(super) fn of(tree: &Tree, table: &Table) -> Self {
        // Each crate of the workspace a row names, by its word, with the
        // names of its rows' functions a value might call.
        let mut asked: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
        for row in table
            .rows
            .iter()
            .filter(|row| row.kind == Kind::Method && !row.is_free())
        {
            asked
                .entry(row.crate_word().to_owned())
                .or_default()
                .insert(row.function());
        }
        // Whether each function asked for is defined with a receiver, by
        // its crate's word and its name: none defined, none asked.
        let mut defined: BTreeMap<(String, String), bool> = BTreeMap::new();
        let mut types: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let files = tree.under(&["crates/"]).filter_map(|(path, bytes)| {
            let word = crate::domains::in_crate(path)?.folder.replace('-', "_");
            let names = asked.get(&word)?;
            // A file that is no Rust is said by the rule's reading of every
            // file; here it defines nothing.
            let (_, tokens) = syntax::is_rust(path)
                .then(|| syntax::lexed(path, bytes, ID).ok())
                .flatten()?;
            Some((word, names, tokens))
        });
        for (word, names, tokens) in files {
            definitions(tokens.stream(), &mut |definition| match definition {
                Definition::Function(name, receiver) if names.contains(name.as_str()) => {
                    *defined.entry((word.clone(), name)).or_default() |= receiver;
                }
                Definition::Function(..) => {}
                Definition::Type(name) => {
                    types.entry(word.clone()).or_default().insert(name);
                }
            });
        }
        let mut receiverless: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for ((krate, name), _) in defined.into_iter().filter(|(_, receiver)| !receiver) {
            receiverless.entry(krate).or_default().insert(name);
        }
        let graph = Graph::of(tree, LOCK).and_then(Result::ok);
        let known = graph
            .iter()
            .flat_map(Graph::versions)
            .map(|(name, _)| name.replace('-', "_"))
            .collect();
        Self {
            receiverless,
            types,
            graph,
            known,
            tests_alone: tests_alone(tree),
        }
    }

    /// The packages the crate of the file at `path` holds, by their words
    /// (`gdk_pixbuf`): none where every crate may be there -- a file of no
    /// crate, or no lock read.
    pub(super) fn beneath(&self, path: &str) -> Option<BTreeSet<String>> {
        let krate = crate::domains::in_crate(path)?;
        self.graph.as_ref()?.held_by(krate.folder, |from, to| {
            !self
                .tests_alone
                .get(from)
                .is_some_and(|tests| tests.contains(to))
        })
    }

    /// Whether a method called on a value by `row`'s function's name, in a
    /// crate that holds the packages `beneath` (none: every one), may be
    /// `row`'s function.
    pub(super) fn may_be(&self, row: &Row, beneath: Option<&BTreeSet<String>>) -> bool {
        let (krate, name) = (row.crate_word(), row.function());
        let reached = row.everywhere
            || !self.known.contains(krate)
            || beneath.is_none_or(|beneath| beneath.contains(krate));
        let receiverless = self
            .receiverless
            .get(krate)
            .is_some_and(|names| names.contains(name))
            && self
                .types
                .get(krate)
                .is_some_and(|types| types.contains(row.holder()));
        reached && !receiverless
    }
}

/// Each member's dev-dependencies of `tree` that are none of its other
/// dependencies, by the packages' names -- a renamed one by its package's,
/// as the root's `[workspace.dependencies]` names it where it is
/// inherited. A manifest that cannot be read is said by the rules of
/// manifests; here it holds none.
fn tests_alone(tree: &Tree) -> BTreeMap<String, BTreeSet<String>> {
    let root = crate::manifests::toml_of(tree, super::dependencies::ROOT, ID).ok();
    let inherited = root
        .as_ref()
        .and_then(|root| root.get("workspace")?.get("dependencies")?.as_table());
    let mut alone = BTreeMap::new();
    let members = crate::manifests::crate_manifests(tree)
        .into_iter()
        .filter_map(|path| {
            let manifest = crate::manifests::toml_of(tree, path, ID).ok()?;
            let name = crate::manifests::package_name(&manifest)?.to_owned();
            Some((name, manifest))
        });
    for (name, manifest) in members {
        let tests = crate::manifests::packages(&manifest, inherited, &["dev-dependencies"]);
        let built = crate::manifests::packages(
            &manifest,
            inherited,
            &["dependencies", "build-dependencies"],
        );
        alone.insert(name, tests.difference(&built).cloned().collect());
    }
    alone
}

/// What a crate's tokens define that says whether a value can call a
/// function of a row.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Definition {
    /// A function, by its name, and whether it takes a receiver.
    Function(String, bool),
    /// A `struct`, an `enum`, a `union` or a `trait`, or the type of an
    /// inherent `impl`, by its name.
    Type(String),
}

/// The words that define a type of its own: a type alias, `type`, is none,
/// for it may name another crate's.
const TYPE_KEYWORDS: [&str; 4] = ["struct", "enum", "union", "trait"];

/// Each function and type `tokens` define, at any depth, handed to `found`:
/// `fn name<T>(&'a mut self, ...)`, `struct Name`.
fn definitions(tokens: Stream<'_>, found: &mut impl FnMut(Definition)) {
    let trees: Vec<Token<'_>> = tokens.into_iter().collect();
    for (index, tree) in trees.iter().enumerate() {
        match tree {
            Token::Group(group) => definitions(group.stream(), found),
            Token::Ident(keyword) if keyword == "fn" => {
                if let Some(Token::Ident(name)) = trees.get(index + 1)
                    && let Some(Token::Group(parameters)) =
                        trees.get(past_generics(&trees, index + 2))
                    && parameters.delimiter() == Delimiter::Parenthesis
                {
                    found(Definition::Function(
                        syntax::unraw(name),
                        takes_self(parameters.stream()),
                    ));
                }
            }
            Token::Ident(keyword) if TYPE_KEYWORDS.iter().any(|word| keyword == word) => {
                if let Some(Token::Ident(name)) = trees.get(index + 1) {
                    found(Definition::Type(syntax::unraw(name)));
                }
            }
            Token::Ident(keyword) if keyword == "impl" && begins_an_item(&trees, index) => {
                if let Some(name) = inherent(&trees[index + 1..]) {
                    found(Definition::Type(name));
                }
            }
            _ => {}
        }
    }
}

/// Whether the word at `index` of `trees` begins an item: it is the first,
/// or follows an item's end (`;` or a body), an attribute or `unsafe` --
/// never a type's place, where `impl Trait` stands for some type: after
/// `->`, `:`, `&`, `<` or `(`.
fn begins_an_item(trees: &[Token<'_>], index: usize) -> bool {
    match index.checked_sub(1).and_then(|before| trees.get(before)) {
        None | Some(Token::Group(_)) => true,
        Some(Token::Ident(word)) => word == "unsafe",
        before => is_punct(before, ';'),
    }
}

/// The type an `impl` whose tokens after the keyword are `after` is of,
/// where it is an inherent one -- which only the crate that defines the
/// type may write, so that it defines the type as a `struct` does: a
/// macro's type the crate makes so is seen. A trait's, `impl T for U`, is
/// none: the last word of the type's path before its generics, its
/// `where` and its body.
fn inherent(after: &[Token<'_>]) -> Option<String> {
    let mut depth = 0_usize;
    let mut last = None;
    for (index, tree) in after.iter().enumerate().skip(past_generics(after, 0)) {
        match tree {
            Token::Group(group) if group.delimiter() == Delimiter::Brace => break,
            Token::Ident(word) if word == "for" => return None,
            Token::Ident(word) if word == "where" => break,
            Token::Ident(word) if depth == 0 => last = Some(syntax::unraw(word)),
            _ if is_punct(Some(tree), '<') => depth += 1,
            _ if is_punct(Some(tree), '>')
                && !is_punct(
                    index.checked_sub(1).and_then(|before| after.get(before)),
                    '-',
                ) =>
            {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    last
}

/// The place in `trees` past the generics that begin at `start`, if any:
/// a `<`, to the `>` that closes it -- the `>` of an arrow, `->`, closes
/// none.
fn past_generics(trees: &[Token<'_>], start: usize) -> usize {
    if !is_punct(trees.get(start), '<') {
        return start;
    }
    let mut depth = 0_usize;
    for (index, tree) in trees.iter().enumerate().skip(start) {
        if is_punct(Some(tree), '<') {
            depth += 1;
        } else if is_punct(Some(tree), '>') && !is_punct(trees.get(index - 1), '-') {
            depth -= 1;
            if depth == 0 {
                return index + 1;
            }
        }
    }
    trees.len()
}

/// Whether `parameters` begin with a receiver: `self`, `mut self`,
/// `&self`, `&mut self`, `&'a self`, `&'a mut self`, or `self: T`, past
/// the attributes on it.
fn takes_self(parameters: Stream<'_>) -> bool {
    let trees: Vec<Token<'_>> = parameters.into_iter().collect();
    let mut index = 0;
    while is_punct(trees.get(index), '#') {
        index += 2;
    }
    if is_punct(trees.get(index), '&') {
        index += 1;
        // A lifetime: its `'`, then its name.
        if is_punct(trees.get(index), '\'') {
            index += 2;
        }
    }
    if matches!(trees.get(index), Some(Token::Ident(word)) if word == "mut") {
        index += 1;
    }
    matches!(trees.get(index), Some(Token::Ident(word)) if word == "self")
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{Callable, Definition, LOCK, definitions, takes_self};
    use crate::Tree;
    use crate::flat::Tokens;
    use crate::owners::read;

    /// What `text` defines.
    fn defined(text: &str) -> Vec<Definition> {
        let mut found = Vec::new();
        let tokens = Tokens::lexed(text);
        definitions(tokens.stream(), &mut |definition| found.push(definition));
        found
    }

    /// Verifies: REQ-CI-59. Technique: partition (each form of a
    /// receiver, one behind an attribute, a parameter that is none,
    /// generics before the parameters that hold an arrow and parentheses of
    /// their own, a function inside an impl and a trait, a `fn` that names
    /// a pointer's type, generics that never close, a `fn` at the end; each
    /// kind of type, an inherent impl's with generics, a path and a
    /// `where` or behind an attribute, a trait's impl -- `unsafe` too --,
    /// `impl Trait` in a type's place and a type alias that are none). Oracle:
    /// specification -- Rust's receivers and items.
    #[test]
    fn a_function_takes_a_receiver_where_its_first_parameter_is_self() {
        for receiver in [
            "self",
            "mut self",
            "&self",
            "&mut self",
            "&'a self",
            "&'a mut self",
            "self: Box<Self>",
            "#[cfg(test)] #[allow(unused)] &self",
        ] {
            let parameters = format!("{receiver}, bytes: &[u8]");
            assert!(
                takes_self(Tokens::lexed(&parameters).stream()),
                "{receiver}"
            );
        }
        for none in ["", "text: &str", "selfish: u8", "&text: &&str", "_: Self"] {
            assert!(!takes_self(Tokens::lexed(none).stream()), "{none}");
        }
        assert_eq!(
            defined(
                "pub struct ErrorName;\nenum Kind {}\nunion Bits { a: u8 }\npub(crate) trait Read {\n    fn read<T: Into<u8>, F: Fn(u8) -> Vec<u8>>(&mut self, into: T, f: F);\n}\nimpl ErrorName {\n    pub fn read(text: &str) -> Self { todo!() }\n}\nimpl<F: Fn() -> u8> crate::made::Made<F, Vec<u8>> where F: Copy {}\nimpl std::fmt::Display for Shown {}\nunsafe impl Sync for Shown {}\n#[cfg(test)]\nimpl Tested {}\nfn made(reader: impl Readable) -> impl Iterator<Item = u8> { todo!() }\nfn boxed(it: Box<impl Into<u8>>, at: &impl Copy) {}\ntype Alias = other::Name;\ntype Pointer = fn(u8) -> u8;\nfn r#type<T\nfn"
            ),
            [
                Definition::Type("ErrorName".to_owned()),
                Definition::Type("Kind".to_owned()),
                Definition::Type("Bits".to_owned()),
                Definition::Type("Read".to_owned()),
                Definition::Function("read".to_owned(), true),
                Definition::Type("ErrorName".to_owned()),
                Definition::Function("read".to_owned(), false),
                Definition::Type("Made".to_owned()),
                Definition::Type("Tested".to_owned()),
                Definition::Function("made".to_owned(), false),
                Definition::Function("boxed".to_owned(), false),
            ]
        );
    }

    /// Verifies: REQ-CI-59. Technique: partition. Oracle: specification.
    /// A method called on a value may be a row's function but where the
    /// row's crate of the workspace defines the row's type and its name
    /// with no receiver -- a crate that defines it with one beside one
    /// without, that defines no function of the name, or that does not
    /// define the type (it exports another crate's again) is read as taking
    /// one -- and where the file's crate holds no package of a
    /// `where-depended` row's crate the workspace's lock holds, a
    /// dependency's own tests' dependencies not held by its dependents; a
    /// row that resolves everywhere, a crate the lock does not know, a file
    /// of no crate and a tree whose lock cannot be read hold every crate.
    #[test]
    fn a_method_called_on_a_value_may_be_a_function_a_value_can_reach() {
        let (table, unread) = read(
            "method\tatomos_dbus::names::ErrorName::read\t-\twhere-depended\ta parser\nmethod\tatomos_dbus::Elsewhere::read\t-\twhere-depended\tanother's again\nmethod\tatomos_dbus::Reader::take\t-\twhere-depended\ta method\nmethod\tatomos_dbus::Gone::away\t-\twhere-depended\tnone of the name\nmethod\tgio::Menu::insert\t-\twhere-depended\ta label\nmethod\trenamed::Thing::insert\t-\twhere-depended\tno package\nmethod\tstd::fs::File::lock\t-\teverywhere\tone lock\nmethod\tlibc::system\t-\twhere-depended\ta shell\n",
        );
        assert_eq!(unread, []);
        let mut tree = Tree::new();
        tree.insert(
            "crates/atomos-dbus/src/names.rs",
            "pub struct ErrorName;\npub struct Gone;\nimpl ErrorName {\n    pub fn read(text: &str) -> Self { todo!() }\n}\nimpl Reader {\n    pub fn take(text: &str) -> Self { todo!() }\n}\n"
                .as_bytes(),
        );
        tree.insert(
            "crates/atomos-dbus/src/reader.rs",
            "pub struct Reader;\nimpl Reader {\n    pub fn take(&mut self) {}\n}\n".as_bytes(),
        );
        tree.insert("crates/atomos-dbus/README.md", "fn away() {}\n".as_bytes());
        tree.insert(
            "crates/atomos-other/src/lib.rs",
            "struct Menu;\nfn insert(&self) {}\n".as_bytes(),
        );
        tree.insert(
            LOCK,
            "version = 4\n\n[[package]]\nname = \"atomos-dbus\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"atomos-desktop\"\nversion = \"0.1.0\"\ndependencies = [\n \"gio\",\n]\n\n[[package]]\nname = \"atomos-tool\"\nversion = \"0.1.0\"\ndependencies = [\n \"gio\",\n]\n\n[[package]]\nname = \"atomos-user\"\nversion = \"0.1.0\"\ndependencies = [\n \"atomos-tool\",\n]\n\n[[package]]\nname = \"gio\"\nversion = \"0.20.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"libc\"\nversion = \"0.2.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
                .as_bytes(),
        );
        // atomos-tool's tests alone depend on gio, under the name the
        // workspace gives it; a manifest that is no TOML and one of no
        // package hold none.
        tree.insert(
            "Cargo.toml",
            "[workspace.dependencies]\nmenus = { package = \"gio\", version = \"0.20\" }\n"
                .as_bytes(),
        );
        tree.insert(
            "crates/atomos-tool/Cargo.toml",
            "[package]\nname = \"atomos-tool\"\n\n[dev-dependencies]\nmenus.workspace = true\n"
                .as_bytes(),
        );
        tree.insert("crates/atomos-broken/Cargo.toml", "[[".as_bytes());
        tree.insert("crates/atomos-virtual/Cargo.toml", "[lints]\n".as_bytes());
        let callable = Callable::of(&tree, &table);
        let may_be = |path: &str| {
            let beneath = callable.beneath(path);
            table
                .rows
                .iter()
                .filter(|row| callable.may_be(row, beneath.as_ref()))
                .map(|row| row.item.as_str())
                .collect::<BTreeSet<_>>()
        };
        let every = BTreeSet::from([
            "atomos_dbus::Elsewhere::read",
            "atomos_dbus::Reader::take",
            "atomos_dbus::Gone::away",
            "gio::Menu::insert",
            "renamed::Thing::insert",
            "std::fs::File::lock",
            "libc::system",
        ]);
        assert_eq!(may_be("fuzz/targets/read.rs"), every);
        assert_eq!(may_be("crates/atomos-unlocked/src/lib.rs"), every);
        assert_eq!(
            may_be("crates/atomos-desktop/src/menu.rs"),
            BTreeSet::from([
                "gio::Menu::insert",
                "renamed::Thing::insert",
                "std::fs::File::lock"
            ])
        );
        assert_eq!(
            may_be("crates/atomos-tool/tests/menu.rs"),
            BTreeSet::from([
                "gio::Menu::insert",
                "renamed::Thing::insert",
                "std::fs::File::lock"
            ])
        );
        assert_eq!(
            may_be("crates/atomos-user/src/lib.rs"),
            BTreeSet::from(["renamed::Thing::insert", "std::fs::File::lock"])
        );
        assert_eq!(
            may_be("crates/atomos-dbus/src/lib.rs"),
            BTreeSet::from([
                "atomos_dbus::Elsewhere::read",
                "atomos_dbus::Reader::take",
                "atomos_dbus::Gone::away",
                "renamed::Thing::insert",
                "std::fs::File::lock"
            ])
        );
        // No lock read: a crate holds every crate.
        tree.insert(LOCK, "[[package]\n".as_bytes());
        let unlocked = Callable::of(&tree, &table);
        assert_eq!(unlocked.beneath("crates/atomos-desktop/src/menu.rs"), None);
        assert_eq!(
            table
                .rows
                .iter()
                .filter(|row| unlocked.may_be(row, None))
                .count(),
            every.len()
        );
    }
}
