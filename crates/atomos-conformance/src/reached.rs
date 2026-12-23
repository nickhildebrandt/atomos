// SPDX-License-Identifier: Apache-2.0

//! §11c, what is written and what is assembled are types apart -- class C,
//! construction: every type atomos-config's reader reads from text is
//! reached from a file a person writes, through fields each read by its
//! own type.
//!
//! A person writes a project file and a machine's file, each read into a
//! type of its own -- `Project` and `MachineFile` -- and the variables
//! block, which either file's reader reads alone before the rest can be
//! rendered (`JustTheBlock`). [`RULE`]: under `atomos-config`'s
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
//! A file the rule cannot read is a finding (fail closed). What it cannot
//! see: a type named like a reached one in another module, which it takes
//! as reached by name; a `Deserialize` written by hand, which is a value's
//! reader and reached as the field's type; and an item a macro writes.

use std::collections::{BTreeMap, BTreeSet};

use crate::syntax::{self, is_test};
use crate::{Case, Class, Finding, Rule, Set, Tree};

/// The paragraph.
const PARAGRAPH: &str = "§11c";

/// The reader's directories.
const PLACES: &[&str] = &[
    "crates/atomos-config/src/schema/",
    "crates/atomos-config/src/project/",
];

/// The types a file a person writes is read into, and the variables block,
/// read alone before either file can be rendered.
const ROOTS: [&str; 3] = ["MachineFile", "Project", "JustTheBlock"];

/// A type that derives `Deserialize`, as the reader declares it.
struct Read {
    /// Its file.
    path: String,
    /// Its line and column.
    place: (usize, usize),
    /// The fields serde reads, for a struct.
    fields: Vec<ReadField>,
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
/// by name, and the names each type alias's type mentions.
#[derive(Default)]
struct Declared {
    read: BTreeMap<String, Vec<Read>>,
    aliases: BTreeMap<String, Vec<String>>,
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
        for item in items {
            match item {
                syn::Item::Struct(item) if derives_deserialize(&item.attrs) => {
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
                    self.declare(&item.ident, path, fields);
                }
                syn::Item::Enum(item) if derives_deserialize(&item.attrs) => {
                    self.declare(&item.ident, path, Vec::new());
                }
                syn::Item::Type(item) => {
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

    /// The type `name`, declared in `path` with `fields`.
    fn declare(&mut self, name: &syn::Ident, path: &str, fields: Vec<ReadField>) {
        self.read.entry(name.to_string()).or_default().push(Read {
            path: path.to_owned(),
            place: syntax::place(name.span()),
            fields,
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

/// Every type of the reader no file's root reaches, and every field of one
/// it reaches that is read as another shape than its type's.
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
        match syntax::read(path, bytes, PARAGRAPH) {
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
                rule: PARAGRAPH,
                message,
            };
            if !reached.contains(name) {
                findings.push(finding(
                    read.place,
                    format!(
                        "`{name}` is read from text and reached from no file a person writes \
                         -- neither `MachineFile`'s nor `Project`'s fields, nor the variables \
                         block read alone: reach it through a field, or derive no Deserialize"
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
    findings
}

/// The roots, well formed, in the reader's files.
const ROOTS_FILE: (&str, &str) = (
    "crates/atomos-config/src/project/mod.rs",
    "#[derive(Deserialize)]\npub struct MachineFile { pub pools: Vec<Spanned<Pool>> }\n\
     #[derive(serde::Deserialize)]\npub struct Project { pub rates: Option<Rates> }\n\
     #[derive(Debug, Deserialize)]\nstruct JustTheBlock { variables: BTreeMap<String, Variable> }\n",
);

/// The rule.
pub(crate) const RULE: Rule = Rule {
    paragraph: PARAGRAPH,
    holds: "every type the reader reads from text is reached from a file a person writes, \
            through fields each read by its own type",
    class: Class::Construction,
    set: Set::Lint,
    places: PLACES,
    check,
    breakers: &[
        Case {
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
        },
        Case {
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
        },
        Case {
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
        },
        Case {
            name: "a file of the reader that is no Rust",
            files: &[
                ROOTS_FILE,
                ("crates/atomos-config/src/schema/broken.rs", "struct {"),
            ],
            links: &[],
        },
    ],
    passers: &[Case {
        name: "every type reached, through a list, an alias, a map and a module, twice, a test's \
               own, a lifetime and a file of no Rust apart",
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
                "crates/atomos-config/src/schema/notes.txt",
                "#[derive(Deserialize)] struct Unread;",
            ),
        ],
        links: &[],
    }],
};

#[cfg(test)]
mod tests {
    use super::{RULE, check};
    use crate::Tree;

    #[test]
    fn a_stray_type_and_a_field_read_by_a_function_are_found_where_they_are_declared() {
        let found = check(&RULE.breakers[0].tree());
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(
            (found[0].path.as_str(), found[0].line),
            ("crates/atomos-config/src/schema/storage.rs", 9)
        );
        assert!(found[0].message.starts_with("`Stray` is read from text"));
        let found = check(&RULE.breakers[1].tree());
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].line, 3);
        assert!(found[0].message.contains("serde's `deserialize_with`"));
        assert_eq!(check(&Tree::new()), []);
    }
}
