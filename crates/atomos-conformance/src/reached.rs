// SPDX-License-Identifier: Apache-2.0

//! C-SCHEMA-1 (§11c), what is written and what is assembled are types
//! apart -- class C,
//! construction: every type atomos-config's reader reads from text is
//! reached from a file a person writes, through fields each read by its
//! own type.
//!
//! A person writes a project file and an image file, each read into a
//! type of its own -- `Project` and `ImageFile` -- and the variables
//! list, which either file's reader reads alone before the rest can be
//! read (`Declarations`). [`RULE`]: under `atomos-config`'s
//! `src/schema/` and `src/project/`, outside the tests, every struct and
//! enum that derives `Deserialize` -- by any path -- is reached from one of
//! those three through the types of the fields serde reads (a field with
//! `skip` or `skip_deserializing` reads none), a type alias followed to its
//! type; one reached by none is a dialect of the language nobody checks.
//! And every field of a struct it reaches is read by its type: none with
//! serde's `deserialize_with`, `with` or `flatten`, which read a field as
//! another shape than its type's -- the schema registry
//! (`schema::registry`, decision 0320) takes a field's shape from its type,
//! so a value with a reader of its own is a type of its own, one type and
//! one reader.
//!
//! The registry's completeness is the compiler's: a type's description
//! destructures it into one binding per field, and a field the pattern
//! misses does not compile. What compiles all the same the rule refuses,
//! reading every description in the reader's crate (an `impl` of the
//! registry's traits for a type of the crate stands nowhere else): a
//! struct the reader reads field by field shaped as one value
//! (`impl Shaped`), which describes none of its fields; and a description
//! (`impl Described`) whose const destructures no `Self { .. }` pattern,
//! or one with `..`, which passes over every field it does not name, or
//! that binds a field serde reads to `_` -- which is for a field serde
//! skips -- or to another pattern than its own name (`_name`), or binds it
//! by its name and gives it to no `Field::of`.
//!
//! A file the rule cannot read is a finding (fail closed). What it cannot
//! see: a type named like a reached one in another module, which it takes
//! as reached by name; a `Deserialize` written by hand, which is a value's
//! reader and reached as the field's type; and an item a macro writes.

use std::collections::{BTreeMap, BTreeSet};

use crate::syntax::{self, is_test};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-SCHEMA-1";

/// The reader's directories, where every type read from text is declared.
const READERS: &[&str] = &[
    "crates/atomos-config/src/schema/",
    "crates/atomos-config/src/project/",
];

/// What the rule reads: the reader's crate, where every description of a
/// type of it stands (a trait's `impl` for a type stands in the crate of
/// either).
const PLACES: &[&str] = &["crates/atomos-config/src/"];

/// The types a file a person writes is read into, and its variables, read
/// alone before the rest of either file can be read; and what a refused
/// machine's file tells the project's others (`project::told::Facing`), its
/// networks and pools read alone from that file.
const ROOTS: [&str; 4] = ["ImageFile", "Project", "Declarations", "Facing"];

/// A type that derives `Deserialize`, as the reader declares it.
struct Read {
    /// Its file.
    path: String,
    /// Its line and column.
    place: (usize, usize),
    /// The fields serde reads, for a struct.
    fields: Vec<ReadField>,
    /// Whether it is a struct, read field by field.
    structure: bool,
}

/// A field serde reads.
struct ReadField {
    /// Its name.
    name: String,
    /// Every name its type mentions, its generic arguments' among them.
    names: Vec<String>,
    /// The attribute that reads it as another shape than its type's, and
    /// its place, where one does.
    other: Option<(&'static str, (usize, usize))>,
}

/// What the reader's files declare: the types that derive `Deserialize`,
/// by name, the names each type alias's type mentions, and each type's
/// descriptions, by the name of the type they describe.
#[derive(Default)]
struct Declared {
    read: BTreeMap<String, Vec<Read>>,
    aliases: BTreeMap<String, Vec<String>>,
    described: BTreeMap<String, Vec<Description>>,
    /// Each `impl Shaped for` a type, by the type's name.
    shaped: BTreeMap<String, Vec<Shaping>>,
}

/// An `impl Shaped for` a type: its file and the place of the type's name.
struct Shaping {
    /// Its file.
    path: String,
    /// The place of the type it names.
    place: (usize, usize),
}

/// An `impl Described for` a type: how its const destructures the type,
/// and what it describes.
struct Description {
    /// Its file.
    path: String,
    /// The place of the type it names.
    place: (usize, usize),
    /// Each `Self { .. }` pattern in it.
    patterns: Vec<Pattern>,
    /// The binding each `Field::of` in it describes: its first argument,
    /// where that is a name.
    described: BTreeSet<String>,
}

/// How a `Self { .. }` pattern of a description binds a field.
enum Binding {
    /// By the field's own name, `name` or `name: name`.
    Named,
    /// To `_`, which is for a field serde skips.
    Wild,
    /// To any other pattern: `_name`, another name, a pattern of parts.
    Other,
}

/// A `Self { .. }` pattern of a description.
#[derive(Default)]
struct Pattern {
    /// Where its `..` is, if it has one.
    rest: Option<(usize, usize)>,
    /// Each field it names.
    fields: Vec<Bound>,
}

/// A field a `Self { .. }` pattern names.
struct Bound {
    /// The field's name.
    field: String,
    /// How the pattern binds it.
    binding: Binding,
    /// The place of the field's name.
    place: (usize, usize),
}

/// The `Self { .. }` patterns of an item and the bindings its `Field::of`
/// calls describe, found by walking it.
#[derive(Default)]
struct Walked {
    patterns: Vec<Pattern>,
    described: BTreeSet<String>,
}

impl<'ast> syn::visit::Visit<'ast> for Walked {
    fn visit_pat_struct(&mut self, pattern: &'ast syn::PatStruct) {
        if pattern.path.is_ident("Self") {
            self.patterns.push(Pattern {
                rest: pattern
                    .rest
                    .as_ref()
                    .map(|rest| syntax::place(rest.dot2_token.spans[0])),
                fields: pattern
                    .fields
                    .iter()
                    .filter_map(|field| {
                        let syn::Member::Named(name) = &field.member else {
                            return None;
                        };
                        let binding = match &*field.pat {
                            syn::Pat::Wild(_) => Binding::Wild,
                            syn::Pat::Ident(bound)
                                if bound.ident == *name && bound.subpat.is_none() =>
                            {
                                Binding::Named
                            }
                            _ => Binding::Other,
                        };
                        Some(Bound {
                            field: name.to_string(),
                            binding,
                            place: syntax::place(name.span()),
                        })
                    })
                    .collect(),
            });
        }
        syn::visit::visit_pat_struct(self, pattern);
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(function) = &*call.func {
            let segments: Vec<String> = function
                .path
                .segments
                .iter()
                .map(|segment| segment.ident.to_string())
                .collect();
            if segments.ends_with(&["Field".to_owned(), "of".to_owned()])
                && let Some(syn::Expr::Path(first)) = call.args.first()
                && let Some(bound) = first.path.get_ident()
            {
                self.described.insert(bound.to_string());
            }
        }
        syn::visit::visit_expr_call(self, call);
    }
}

/// The registry's trait an `impl` is of, `Described` or `Shaped`, and the
/// name of the type it is for, where `item` is one: the last segment of
/// each path.
fn registered(item: &syn::ItemImpl) -> Option<(&syn::Ident, &syn::Ident)> {
    let (trait_path, _) = item.trait_.as_ref()?;
    let registry_trait = &trait_path.segments.last()?.ident;
    if registry_trait != "Described" && registry_trait != "Shaped" {
        return None;
    }
    let syn::Type::Path(self_type) = &*item.self_ty else {
        return None;
    };
    let name = &self_type.path.segments.last()?.ident;
    Some((registry_trait, name))
}

/// Every name `ty` mentions, its generic arguments' among them.
fn named(ty: &syn::Type, names: &mut Vec<String>) {
    let syn::Type::Path(path) = ty else {
        return;
    };
    for segment in &path.path.segments {
        names.push(segment.ident.to_string());
        if let syn::PathArguments::AngleBracketed(arguments) = &segment.arguments {
            for argument in &arguments.args {
                if let syn::GenericArgument::Type(inner) = argument {
                    named(inner, names);
                }
            }
        }
    }
}

/// Whether `attributes` derive `Deserialize`, by any path.
fn derives_deserialize(attributes: &[syn::Attribute]) -> bool {
    attributes
        .iter()
        .filter(|attribute| attribute.path().is_ident("derive"))
        .any(|attribute| {
            attribute
                .parse_args_with(
                    syn::punctuated::Punctuated::<syn::Path, syn::Token![,]>::parse_terminated,
                )
                .is_ok_and(|paths| {
                    paths.iter().any(|path| {
                        path.segments
                            .last()
                            .is_some_and(|segment| segment.ident == "Deserialize")
                    })
                })
        })
}

/// The words of a field's `#[serde(..)]` attributes, each with its place:
/// `default`, `skip`, `deserialize_with`, ...
fn serde_words(attributes: &[syn::Attribute]) -> Vec<(String, (usize, usize))> {
    let mut words = Vec::new();
    for attribute in attributes
        .iter()
        .filter(|attribute| attribute.path().is_ident("serde"))
    {
        let _ = attribute.parse_nested_meta(|meta| {
            words.extend(
                meta.path
                    .get_ident()
                    .map(|word| (word.to_string(), syntax::place(word.span()))),
            );
            if meta.input.peek(syn::Token![=]) {
                let _: syn::Expr = meta.value()?.parse()?;
            } else if meta.input.peek(syn::token::Paren) {
                let _ = meta.parse_nested_meta(|_| Ok(()));
            }
            Ok(())
        });
    }
    words
}

impl Declared {
    /// What `items` of the file at `path` declare, a test's module passed
    /// over.
    fn items(&mut self, items: &[syn::Item], path: &str) {
        let reader = READERS.iter().any(|place| path.starts_with(place));
        for item in items {
            match item {
                syn::Item::Struct(item) if reader && derives_deserialize(&item.attrs) => {
                    let mut fields = Vec::new();
                    for field in &item.fields {
                        let words = serde_words(&field.attrs);
                        if words
                            .iter()
                            .any(|(word, _)| word == "skip" || word == "skip_deserializing")
                        {
                            continue;
                        }
                        let other = words.iter().find_map(|(word, place)| {
                            ["deserialize_with", "with", "flatten"]
                                .into_iter()
                                .find(|refused| word == refused)
                                .map(|refused| (refused, *place))
                        });
                        let mut names = Vec::new();
                        named(&field.ty, &mut names);
                        fields.push(ReadField {
                            name: field
                                .ident
                                .as_ref()
                                .map_or_else(String::new, ToString::to_string),
                            names,
                            other,
                        });
                    }
                    self.declare(&item.ident, path, fields, true);
                }
                syn::Item::Enum(item) if reader && derives_deserialize(&item.attrs) => {
                    self.declare(&item.ident, path, Vec::new(), false);
                }
                syn::Item::Impl(item) => match registered(item) {
                    Some((registry_trait, name)) if registry_trait == "Shaped" => {
                        self.shaped
                            .entry(name.to_string())
                            .or_default()
                            .push(Shaping {
                                path: path.to_owned(),
                                place: syntax::place(name.span()),
                            });
                    }
                    Some((_, name)) => {
                        let mut walked = Walked::default();
                        syn::visit::Visit::visit_item_impl(&mut walked, item);
                        self.described
                            .entry(name.to_string())
                            .or_default()
                            .push(Description {
                                path: path.to_owned(),
                                place: syntax::place(name.span()),
                                patterns: walked.patterns,
                                described: walked.described,
                            });
                    }
                    None => {}
                },
                syn::Item::Type(item) if reader => {
                    let mut names = Vec::new();
                    named(&item.ty, &mut names);
                    self.aliases.insert(item.ident.to_string(), names);
                }
                syn::Item::Mod(module) if !is_test(&module.attrs) => {
                    if let Some((_, inner)) = &module.content {
                        self.items(inner, path);
                    }
                }
                _ => {}
            }
        }
    }

    /// The type `name`, declared in `path` with `fields`, a struct or not.
    fn declare(&mut self, name: &syn::Ident, path: &str, fields: Vec<ReadField>, structure: bool) {
        self.read.entry(name.to_string()).or_default().push(Read {
            path: path.to_owned(),
            place: syntax::place(name.span()),
            fields,
            structure,
        });
    }

    /// Every name of a type that derives `Deserialize` the roots reach.
    fn reached(&self) -> BTreeSet<String> {
        let mut reached = BTreeSet::new();
        let mut waiting: Vec<String> = ROOTS.map(str::to_owned).to_vec();
        while let Some(name) = waiting.pop() {
            let Some(read) = self.read.get(&name) else {
                continue;
            };
            if !reached.insert(name) {
                continue;
            }
            for field in read.iter().flat_map(|read| &read.fields) {
                for name in &field.names {
                    waiting.push(name.clone());
                    if let Some(aliased) = self.aliases.get(name) {
                        waiting.extend(aliased.iter().cloned());
                    }
                }
            }
        }
        reached
    }
}

/// Every type of the reader no file's root reaches, every field of one it
/// reaches that is read as another shape than its type's, and every place
/// a description lets a field through undescribed.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut declared = Declared::default();
    let mut findings = Vec::new();
    for (path, bytes) in tree.under(PLACES) {
        if std::path::Path::new(path)
            .extension()
            .is_none_or(|extension| extension != "rs")
        {
            continue;
        }
        match syntax::read(path, bytes, ID) {
            Ok(file) => declared.items(&file.items, path),
            Err(unread) => findings.push(unread),
        }
    }
    let reached = declared.reached();
    for (name, reads) in &declared.read {
        for read in reads {
            let finding = |(line, column): (usize, usize), message: String| Finding {
                path: read.path.clone(),
                line,
                column,
                rule: ID,
                message,
            };
            if !reached.contains(name) {
                findings.push(finding(
                    read.place,
                    format!(
                        "`{name}` is read from text and reached from no file a person writes \
                         -- neither `ImageFile`'s nor `Project`'s fields, nor the variables \
                         or a refused machine's facing read alone: reach it through a field, \
                         or derive no Deserialize"
                    ),
                ));
                continue;
            }
            for field in &read.fields {
                if let Some((attribute, place)) = field.other {
                    findings.push(finding(
                        place,
                        format!(
                            "`{name}.{}` is read by serde's `{attribute}` and not by its \
                             type, whose shape the schema registry takes: give the value a \
                             type with its own reader",
                            field.name
                        ),
                    ));
                }
            }
        }
    }
    findings.extend(declared.undescribed());
    findings
}

impl Declared {
    /// Every place a struct the reader reads lets a field through
    /// undescribed: shaped as a value rather than described, or described
    /// by no `Self { .. }` pattern, by one with `..`, or with a field serde
    /// reads bound to `_` or another pattern than its name, or bound and
    /// described by no `Field::of`.
    fn undescribed(&self) -> Vec<Finding> {
        let mut findings = Vec::new();
        for (name, reads) in &self.read {
            if !reads.iter().any(|read| read.structure) {
                continue;
            }
            for shaping in self.shaped.get(name).into_iter().flatten() {
                // Two types of the reader may share a name, each in its own
                // module: an `impl` in the file that declares a type of its
                // name is for that type.
                let beside: Vec<&Read> = reads
                    .iter()
                    .filter(|read| read.path == shaping.path)
                    .collect();
                if !beside.is_empty() && !beside.iter().any(|read| read.structure) {
                    continue;
                }
                findings.push(Finding {
                    path: shaping.path.clone(),
                    line: shaping.place.0,
                    column: shaping.place.1,
                    rule: ID,
                    message: format!(
                        "`{name}` is read from text field by field and shaped as one value, \
                         which describes none of its fields: describe it, `impl Described`"
                    ),
                });
            }
            let read: BTreeSet<&str> = reads
                .iter()
                .flat_map(|read| &read.fields)
                .map(|field| field.name.as_str())
                .collect();
            for description in self.described.get(name).into_iter().flatten() {
                findings.extend(description.lets_through(name, &read));
            }
        }
        findings
    }
}

impl Description {
    /// Every place this description of `name`, whose fields serde reads
    /// are `read`, lets one of them through undescribed.
    fn lets_through(&self, name: &str, read: &BTreeSet<&str>) -> Vec<Finding> {
        let finding = |(line, column): (usize, usize), message: String| Finding {
            path: self.path.clone(),
            line,
            column,
            rule: ID,
            message,
        };
        let mut findings = Vec::new();
        if self.patterns.is_empty() {
            findings.push(finding(
                self.place,
                format!(
                    "the description of `{name}` destructures no `Self {{ .. }}`: bind each of \
                     its fields, so that one it misses does not compile"
                ),
            ));
        }
        for pattern in &self.patterns {
            if let Some(place) = pattern.rest {
                findings.push(finding(
                    place,
                    format!(
                        "the description of `{name}` destructures it with `..`, which passes \
                         over every field it does not name: name each"
                    ),
                ));
            }
            for Bound {
                field,
                binding,
                place,
            } in &pattern.fields
            {
                if !read.contains(field.as_str()) {
                    continue;
                }
                let why = match binding {
                    Binding::Wild => "binds it to `_`, for a field serde skips",
                    Binding::Other => "binds it to another pattern than its name",
                    Binding::Named if !self.described.contains(field) => {
                        "binds it and gives it to no `Field::of`"
                    }
                    Binding::Named => continue,
                };
                findings.push(finding(
                    *place,
                    format!(
                        "`{name}.{field}` is read from text and its description {why}: bind it \
                         by its name and describe it, `Field::of({field}, ..)`"
                    ),
                ));
            }
        }
        findings
    }
}

/// The roots, well formed, in the reader's files.
const ROOTS_FILE: (&str, &str) = (
    "crates/atomos-config/src/project/mod.rs",
    "#[derive(Deserialize)]\npub struct ImageFile { pub pools: Vec<Spanned<Pool>> }\n\
     #[derive(serde::Deserialize)]\npub struct Project { pub rates: Option<Rates> }\n\
     #[derive(Debug, Deserialize)]\nstruct Declarations { variables: Vec<Spanned<Variable>> }\n",
);

/// A struct of the reader the roots reach, a field of which serde skips.
const DESCRIBED_POOL: (&str, &str) = (
    "crates/atomos-config/src/schema/storage.rs",
    "#[derive(Deserialize)]\npub struct Pool {\n    pub name: String,\n    pub rate: Rate,\n    \
     #[serde(skip)]\n    pub cache: u8,\n}\n\
     type Rates = Vec<Rate>;\n#[derive(Deserialize)]\npub enum Rate { One }\n\
     #[derive(Deserialize)]\npub struct Variable { value: String }\n",
);

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every type the reader reads from text is reached from a file a person writes, \
            through fields each read by its own type, and its description destructures it \
            whole, every field serde reads bound by its name and given to a `Field::of`",
    verifies: &[],
    class: Class::Construction,
    set: Set::Lint,
    // Reached from a root, matched to the tree: a type's finding rests on
    // every file that reads it.
    reach: Reach::Tree,
    places: PLACES,
    // Its structs and their descriptions' destructures: syntax trees.
    reads: Reads::Rust,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a struct read from text that no root reaches",
            files: &[
                ROOTS_FILE,
                (
                    "crates/atomos-config/src/schema/storage.rs",
                    "#[derive(Deserialize)]\npub struct Pool { pub name: String }\n\
                     type Rates = Spanned<Vec<Rate>>;\n#[derive(Deserialize)]\npub enum Rate { One }\n\
                     #[derive(Deserialize)]\npub struct Variable { value: String }\n\
                     #[derive(Deserialize)]\npub struct Stray { pub name: String }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-config/src/schema/storage.rs",
                line: 9,
                says: "`Stray` is read from text and reached from no file a person writes -- neither `ImageFile`'s nor `Project`'s fields, nor the variables or a refused machine's",
            }]),
        },
        Breaker {
            name: "a field read by a function of its own",
            files: &[
                ROOTS_FILE,
                (
                    "crates/atomos-config/src/schema/files.rs",
                    "#[derive(Deserialize)]\npub struct Pool {\n    #[serde(default, deserialize_with = \"quoted\")]\n    pub mode: Option<String>,\n}\n\
                     type Rates = Vec<Rate>;\n#[derive(Deserialize)]\npub enum Rate { One }\n\
                     #[derive(Deserialize)]\npub struct Variable { value: String }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-config/src/schema/files.rs",
                line: 3,
                says: "`Pool.mode` is read by serde's `deserialize_with` and not by its type, whose shape the schema registry takes: give the value a type with its own reader",
            }]),
        },
        Breaker {
            name: "a field flattened into its block",
            files: &[
                ROOTS_FILE,
                (
                    "crates/atomos-config/src/schema/storage.rs",
                    "#[derive(Deserialize)]\npub struct Pool {\n    #[serde(flatten)]\n    pub rest: Variable,\n}\n\
                     type Rates = Vec<Rate>;\n#[derive(Deserialize)]\npub enum Rate { One }\n\
                     #[derive(Deserialize)]\npub struct Variable { value: String }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-config/src/schema/storage.rs",
                line: 3,
                says: "`Pool.rest` is read by serde's `flatten` and not by its type, whose shape the schema registry takes: give the value a type with its own reader",
            }]),
        },
        Breaker {
            name: "a field serde reads bound to `_` in its type's description",
            files: &[
                ROOTS_FILE,
                DESCRIBED_POOL,
                (
                    "crates/atomos-config/src/schema/registered.rs",
                    "impl Described for Pool {\n    \
                    const BLOCK: &'static Block = {\n        \
                    let (name, rate) = match None::<&Self> {\n            \
                    Some(Self { name, rate: _, cache: _ }) => (Some(name), None::<&Rate>),\n            \
                    None => (None, None),\n        \
                    };\n        \
                    &Block { name: \"Pool\", fields: &[Field::of(name, \"name\"), Field::of(rate, \"rate\")] }\n    \
                    };\n\
                    }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-config/src/schema/registered.rs",
                line: 4,
                says: "`Pool.rate` is read from text and its description binds it to `_`, for a field serde skips: bind it by its name and describe it, `Field::of(rate, ..)`",
            }]),
        },
        Breaker {
            name: "a field serde reads bound to another name than its own",
            files: &[
                ROOTS_FILE,
                DESCRIBED_POOL,
                (
                    "crates/atomos-config/src/schema/registered.rs",
                    "impl Described for Pool {\n    \
                    const BLOCK: &'static Block = {\n        \
                    let (name, rate) = match None::<&Self> {\n            \
                    Some(Self { name, rate: _rate, cache: _ }) => (Some(name), None::<&Rate>),\n            \
                    None => (None, None),\n        \
                    };\n        \
                    &Block { name: \"Pool\", fields: &[Field::of(name, \"name\"), Field::of(rate, \"rate\")] }\n    \
                    };\n\
                    }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-config/src/schema/registered.rs",
                line: 4,
                says: "`Pool.rate` is read from text and its description binds it to another pattern than its name: bind it by its name and describe it, `Field::of(rate, ..)`",
            }]),
        },
        Breaker {
            name: "a field bound by its name and given to no `Field::of`",
            files: &[
                ROOTS_FILE,
                DESCRIBED_POOL,
                (
                    "crates/atomos-config/src/schema/registered.rs",
                    "impl Described for Pool {\n    \
                    const BLOCK: &'static Block = {\n        \
                    let (name, _) = match None::<&Self> {\n            \
                    Some(Self { name, rate, cache: _ }) => (Some(name), Some(rate)),\n            \
                    None => (None, None),\n        \
                    };\n        \
                    &Block { name: \"Pool\", fields: &[Field::of(name, \"name\")] }\n    \
                    };\n\
                    }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-config/src/schema/registered.rs",
                line: 4,
                says: "`Pool.rate` is read from text and its description binds it and gives it to no `Field::of`: bind it by its name and describe it, `Field::of(rate, ..)`",
            }]),
        },
        Breaker {
            name: "a description that destructures its type with `..`",
            files: &[
                ROOTS_FILE,
                DESCRIBED_POOL,
                (
                    "crates/atomos-config/src/schema/registered.rs",
                    "impl registry::Described for Pool {\n    \
                    const BLOCK: &'static Block = {\n        \
                    let (name, rate) = match None::<&Self> {\n            \
                    Some(Self { name, .. }) => (Some(name), None::<&Rate>),\n            \
                    None => (None, None),\n        \
                    };\n        \
                    &Block { name: \"Pool\", fields: &[Field::of(name, \"name\"), Field::of(rate, \"rate\")] }\n    \
                    };\n\
                    }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-config/src/schema/registered.rs",
                line: 4,
                says: "the description of `Pool` destructures it with `..`, which passes over every field it does not name: name each",
            }]),
        },
        Breaker {
            name: "a description that destructures nothing",
            files: &[
                ROOTS_FILE,
                DESCRIBED_POOL,
                (
                    "crates/atomos-config/src/schema/registered.rs",
                    "impl Described for Pool {\n    \
                    const BLOCK: &'static Block = &Block { name: \"Pool\" };\n\
                    }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-config/src/schema/registered.rs",
                line: 1,
                says: "the description of `Pool` destructures no `Self { .. }`: bind each of its fields, so that one it misses does not compile",
            }]),
        },
        Breaker {
            name: "a description outside the reader's directories, a field bound to `_`",
            files: &[
                ROOTS_FILE,
                DESCRIBED_POOL,
                (
                    "crates/atomos-config/src/workload/registered.rs",
                    "impl Described for Pool {\n    \
                    const BLOCK: &'static Block = {\n        \
                    let (name, rate) = match None::<&Self> {\n            \
                    Some(Self { name, rate: _, cache: _ }) => (Some(name), None::<&Rate>),\n            \
                    None => (None, None),\n        \
                    };\n        \
                    &Block { name: \"Pool\", fields: &[Field::of(name, \"name\"), Field::of(rate, \"rate\")] }\n    \
                    };\n\
                    }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-config/src/workload/registered.rs",
                line: 4,
                says: "`Pool.rate` is read from text and its description binds it to `_`, for a field serde skips: bind it by its name and describe it, `Field::of(rate, ..)`",
            }]),
        },
        Breaker {
            name: "a struct read field by field and shaped as one value",
            files: &[
                ROOTS_FILE,
                DESCRIBED_POOL,
                (
                    "crates/atomos-config/src/schema/registered.rs",
                    "impl Shaped for Pool {\n    \
                    const SHAPE: Shape = Shape::Value(Value::Text);\n\
                    }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-config/src/schema/registered.rs",
                line: 1,
                says: "`Pool` is read from text field by field and shaped as one value, which describes none of its fields: describe it, `impl Described`",
            }]),
        },
        Breaker {
            name: "a file of the reader that is no Rust",
            files: &[
                ROOTS_FILE,
                ("crates/atomos-config/src/schema/broken.rs", "struct {"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-config/src/schema/broken.rs",
                line: 0,
                says: "is no Rust the rule can read (line 1, column 8: cannot parse string into token stream; the compiler refuses it too)",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "every type reached, through a list, an alias and a module, twice, a test's \
               own, a lifetime and a file of no Rust apart; a description that binds every field \
               and `_` only for one serde skips, and one of a type serde does not read that \
               destructures another struct, a field by its number and a call of no path; an `impl` \
               for a type of no path; and an enum shaped as one value beside its declaration, \
               whose name a struct described in another module shares",
        files: &[
            ROOTS_FILE,
            (
                "crates/atomos-config/src/schema/storage.rs",
                "#[derive(Deserialize)]\npub struct Pool {\n    #[serde(rename(deserialize = \"pool\"))]\n    pub name: String,\n    \
                 #[serde(skip)]\n    pub cache: u8,\n    pub address: [u8; 4],\n    \
                 pub label: Cow<'static, str>,\n    pub nested: inner::Nested,\n}\n\
                 mod inner {\n    #[derive(Deserialize)]\n    pub struct Nested { pub spare: Option<super::Pool> }\n}\n\
                 type Rates = Spanned<Vec<Spanned<Rate>>>;\n#[derive(Deserialize)]\npub enum Rate { One }\n\
                 #[derive(Deserialize)]\npub struct Variable { #[serde(default)] value: Option<String> }\n\
                 #[derive(Debug)]\npub struct Assembled { pub pools: Vec<Pool> }\n\
                 #[cfg(test)]\nmod tests {\n    #[derive(Deserialize)]\n    struct Fixture { a: u8 }\n}\n",
            ),
            (
                "crates/atomos-config/src/schema/networks.rs",
                "#[derive(Deserialize)]\npub enum Pool { Shared }\n\
                 impl Shaped for Pool {\n    \
                 const SHAPE: Shape = Shape::Value(Value::Text);\n\
                 }\n",
            ),
            (
                "crates/atomos-config/src/schema/notes.txt",
                "#[derive(Deserialize)] struct Unread;",
            ),
            (
                "crates/atomos-config/src/schema/registered.rs",
                "impl registry::Described for Pool {\n    \
                const BLOCK: &'static Block = {\n        \
                let (name, address, label, nested) = match None::<&Self> {\n            \
                Some(Self { name, cache: _, address, label, nested }) => (Some(name), Some(address), Some(label), Some(nested)),\n            \
                None => (None, None, None, None),\n        \
                };\n        \
                &Block { name: \"Pool\", fields: &[\n            \
                Field::of(name, \"name\"),\n            \
                registry::Field::of(address, \"address\"),\n            \
                Field::of(label, \"label\"),\n            \
                Field::of(nested, \"nested\"),\n        \
                ] }\n    \
                };\n\
                }\n\
                impl Described for Nested {\n    \
                const BLOCK: &'static Block = {\n        \
                let (spare,) = match None::<&Self> {\n            \
                Some(Self { spare }) => (Some(spare),),\n            \
                None => (None,),\n        \
                };\n        \
                &Block { name: \"Nested\", fields: &[Field::of(spare, \"spare\")] }\n    \
                };\n\
                }\n\
                impl Described for Assembled {\n    \
                const BLOCK: &'static Block = {\n        \
                let Assembled { pools } = (Self::made)();\n        \
                let Self { 0: first } = Wrapped(pools);\n        \
                &Block { name: \"Assembled\" }\n    \
                };\n\
                }\n\
                impl Described for [Rate] {}\n\
                impl Shaped for Rate {\n    \
                const SHAPE: Shape = Shape::Value(Value::Text);\n\
                }\n",
            ),
        ],
        links: &[],
    }]),
};

#[cfg(test)]
mod tests {
    use super::{RULE, check};
    use crate::Tree;

    #[test]
    fn a_stray_type_and_a_field_read_by_a_function_are_found_where_they_are_declared() {
        let found = check(&RULE.breakers.all()[0].tree());
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(
            (found[0].path.as_str(), found[0].line),
            ("crates/atomos-config/src/schema/storage.rs", 9)
        );
        assert!(found[0].message.starts_with("`Stray` is read from text"));
        let found = check(&RULE.breakers.all()[1].tree());
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].line, 3);
        assert!(found[0].message.contains("serde's `deserialize_with`"));
        assert_eq!(check(&Tree::new()), []);
    }

    #[test]
    fn a_field_a_description_lets_through_is_found_where_the_description_lets_it() {
        // Each breaker of a description, by its index, with the file, line
        // and column of its one finding and a part of what it says: `rate`,
        // which serde reads, let through; `cache`, which it skips, bound
        // to `_` in every one, passes.
        let registered = "crates/atomos-config/src/schema/registered.rs";
        for (index, path, place, said) in [
            (
                3,
                registered,
                (4, 31),
                "`Pool.rate` is read from text and its description binds it to `_`",
            ),
            (
                4,
                registered,
                (4, 31),
                "binds it to another pattern than its name",
            ),
            (
                5,
                registered,
                (4, 31),
                "binds it and gives it to no `Field::of`",
            ),
            (6, registered, (4, 31), "destructures it with `..`"),
            (7, registered, (1, 20), "destructures no `Self"),
            (
                8,
                "crates/atomos-config/src/workload/registered.rs",
                (4, 31),
                "binds it to `_`",
            ),
            (9, registered, (1, 17), "shaped as one value"),
        ] {
            let found = check(&RULE.breakers.all()[index].tree());
            assert_eq!(found.len(), 1, "{index}: {found:?}");
            assert_eq!(
                (found[0].path.as_str(), (found[0].line, found[0].column)),
                (path, place),
                "{index}"
            );
            assert!(
                found[0].message.contains(said),
                "{index}: {}",
                found[0].message
            );
            assert_eq!(found[0].rule, "C-SCHEMA-1");
        }
    }
}
