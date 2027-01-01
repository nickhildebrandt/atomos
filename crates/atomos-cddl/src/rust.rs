// SPDX-License-Identifier: Apache-2.0

//! The Rust a model generates: a type for each definition and its
//! encoding on `atomos-cbor`, through the hand-written `wire` module of the
//! crate the code is generated into, whose functions each generated line
//! calls.
//!
//! These files are written, each under the mark `@generated`:
//!
//! - `mod.rs`: the schema's digest, the bound on a message, and every type
//!   -- a struct for a record, an enum of the records for a choice (a
//!   record boxed where it would make the enum large), a fieldless enum
//!   for an enumeration;
//! - `codec/`: each type's `wire::Item`: its value written, with every
//!   bound checked, and read back from a value, every bound checked again
//!   -- in a file for each message of one side, `codec/<message>.rs`, which
//!   holds the message's and its records' codecs, and `codec/others.rs` for
//!   the rest, so that no file grows with the whole schema;
//! - `tests.rs`, compiled for the crate's tests alone: a value of each type
//!   drawn from a source of numbers, within its bounds, and one value of
//!   each record of a choice -- what the tests' properties and the vectors
//!   of the differential test are made of.
//!
//! A schema's integer range takes the narrowest of `u8`, `u16`, `u32`,
//! `u64` or `i64` that holds it; a secret `atomos_secret::SecretString`; a
//! person's text `wire::Personal<String>` and bytes
//! `wire::Personal<Vec<u8>>`, whose `Debug` says their length alone; a
//! public text `String` and bytes `Vec<u8>`; a list `Vec`, an optional
//! `Option`, a descriptor `wire::Descriptor`. A record, and a choice of
//! records, that holds a secret -- itself, or through a member's record or
//! choice -- derives `Debug` alone: no `Clone`, so that no copy of the
//! secret is made by a clone of its message, and no `PartialEq`, which a
//! secret has none of.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use atomos_secret_patterns::names::{Naming, naming};

use crate::Generated;
use crate::model::{Definition, Field, Holding, Kind, Model, Shape, Value};
use crate::naming::{grouped, snake, upper_camel};

/// The estimated bytes past which a record is boxed in its choice's enum,
/// so that the enum stays the size of its smaller records (Clippy's
/// `large_enum_variant` judges a difference of 200).
const BOXED_PAST: usize = 96;

/// The part of the codecs no message of a side holds.
const OTHERS: &str = "others";

/// The type a secret is held in: atomos-secret's, in secret memory, wiped
/// when it goes and never printed (decision 0156).
const SECRET: &str = "atomos_secret::SecretString";

/// The type a person's text or bytes are held in, whose `Debug` says their
/// length alone: the crate's own, beside its codec.
const PERSONAL: &str = "crate::wire::Personal";

/// The names no message's part of the codecs takes: `codec/mod.rs` and
/// the part no message holds are files of their own.
pub(crate) const RESERVED: [&str; 2] = ["mod", OTHERS];

/// The Rust of `model`, for a schema whose FNV-1a of 128 bits is `digest` and whose
/// file the code names as `schema`; `roots` are the choices that are a
/// message of one side, each of which has a file of codecs of its own:
/// `mod.rs`, `codec/mod.rs`, `codec/<part>.rs` for each part and
/// `tests.rs`.
#[must_use]
pub fn generated(
    model: &Model,
    digest: &[u8; 16],
    schema: &str,
    most_message: u64,
    roots: &[&str],
) -> Generated {
    let generator = Generator {
        model,
        secret: secret_holders(model),
    };
    let parts = generator.parts(roots);
    let mut files = vec![
        (
            "mod.rs".to_owned(),
            generator.types(digest, schema, most_message),
        ),
        ("codec/mod.rs".to_owned(), codec_module(schema, &parts)),
    ];
    for (part, definitions) in &parts {
        files.push((
            format!("codec/{part}.rs"),
            generator.codec(schema, definitions),
        ));
    }
    files.push(("tests.rs".to_owned(), generator.drawn(schema)));
    files
}

/// Whether `field` is named as a secret by the words of its name, split at
/// `-`, as CONTRIBUTING §5d rule 48 reads a field's (the one list of
/// `atomos_secret_patterns::names`), and holds its value as plain text or
/// bytes -- a secret's word where it holds text or bytes, key material's
/// where it holds bytes, alone, in a list or as an optional --: its rule
/// is none of the secrets, and the generator refuses it.
pub(crate) fn unsecret(field: &Field) -> bool {
    let words: Vec<&str> = field.name.split('-').collect();
    match naming(&words) {
        Naming::Secret => plain(&field.shape, true),
        Naming::Material => plain(&field.shape, false),
        Naming::Neither => false,
    }
}

/// Whether a value of `shape` holds bytes, or text where `text` is, as no
/// secret.
fn plain(shape: &Shape, text: bool) -> bool {
    match shape {
        Shape::Bytes { .. } => true,
        Shape::Text { .. } => text,
        Shape::List { item, .. } => plain(item, text),
        Shape::Optional(inner) => plain(inner, text),
        Shape::Secret { .. }
        | Shape::Integer { .. }
        | Shape::Bool
        | Shape::Descriptor(_)
        | Shape::Named(_) => false,
    }
}

/// The records and choices of `model` that hold a secret: a member of a
/// secret's shape, or of a record or a choice that holds one, alone, in a
/// list or as an optional. Each definition is judged once, by its name.
fn secret_holders(model: &Model) -> BTreeSet<String> {
    let mut judged = BTreeMap::new();
    for definition in &model.definitions {
        holds_secret(model, &definition.name, &mut judged);
    }
    judged
        .into_iter()
        .filter_map(|(name, holds)| holds.then_some(name))
        .collect()
}

/// Whether the definition `name` holds a secret, each name judged once
/// into `judged`. The model has refused a definition that names itself
/// and a descent deeper than its bound, so the descent ends.
fn holds_secret(model: &Model, name: &str, judged: &mut BTreeMap<String, bool>) -> bool {
    if let Some(holds) = judged.get(name) {
        return *holds;
    }
    let holds = match model.definition(name).map(|definition| &definition.kind) {
        Some(Kind::Record(record)) => record
            .fields
            .iter()
            .any(|field| shape_holds_secret(model, &field.shape, judged)),
        Some(Kind::Choice(records)) => records
            .iter()
            .any(|record| holds_secret(model, record, judged)),
        Some(Kind::Enumeration(_)) | None => false,
    };
    judged.insert(name.to_owned(), holds);
    holds
}

/// Whether a value of `shape` holds a secret.
fn shape_holds_secret(model: &Model, shape: &Shape, judged: &mut BTreeMap<String, bool>) -> bool {
    match shape {
        Shape::Secret { .. } => true,
        Shape::Named(name) => holds_secret(model, name, judged),
        Shape::List { item, .. } => shape_holds_secret(model, item, judged),
        Shape::Optional(inner) => shape_holds_secret(model, inner, judged),
        Shape::Integer { .. }
        | Shape::Bool
        | Shape::Text { .. }
        | Shape::Bytes { .. }
        | Shape::Descriptor(_) => false,
    }
}

/// `codec/mod.rs`: the parts of the codecs.
fn codec_module(schema: &str, parts: &[(String, Vec<&Definition>)]) -> String {
    let mut out = heading(schema);
    out.push_str(
        "//! Each type's encoding: its value written and read, every bound of\n\
         //! the schema checked both ways; a file for each message of one side,\n\
         //! with its records, and one for the rest.\n\n",
    );
    for (part, _) in parts {
        let _ = writeln!(out, "mod {part};");
    }
    trimmed(&out)
}

/// What the files are generated from.
#[derive(Debug)]
struct Generator<'a> {
    /// The model.
    model: &'a Model,
    /// The records and choices that hold a secret, by name.
    secret: BTreeSet<String>,
}

/// The head every file begins with.
fn heading(schema: &str) -> String {
    format!(
        "// SPDX-License-Identifier: Apache-2.0\n//\n// @generated by atomos-cddl from {schema}.\n\
         // Never edited by hand: ci/generated.tsv names the command that writes it.\n\n"
    )
}

/// `lines` as documentation at `indent`, `///` before each; `otherwise`
/// where there are none.
fn documented(lines: &[String], indent: &str, otherwise: &str) -> String {
    let mut written = String::new();
    if lines.iter().all(String::is_empty) {
        let _ = writeln!(written, "{indent}/// {otherwise}");
        return written;
    }
    for line in lines {
        if line.is_empty() {
            let _ = writeln!(written, "{indent}///");
        } else {
            let _ = writeln!(written, "{indent}/// {line}");
        }
    }
    written
}

/// A number as Rust writes a literal, grouped.
fn literal(number: i128) -> String {
    grouped(number, '_')
}

/// The narrowest Rust integer that holds `low..=high`.
fn integer_type(low: i64, high: i64) -> &'static str {
    if low < 0 {
        "i64"
    } else if high <= i64::from(u8::MAX) {
        "u8"
    } else if high <= i64::from(u16::MAX) {
        "u16"
    } else if high <= i64::from(u32::MAX) {
        "u32"
    } else {
        "u64"
    }
}

/// The Rust type of `shape`.
fn rust_type(shape: &Shape) -> String {
    match shape {
        Shape::Integer { low, high } => integer_type(*low, *high).to_owned(),
        Shape::Bool => "bool".to_owned(),
        Shape::Text {
            holding: Holding::Public,
            ..
        } => "String".to_owned(),
        Shape::Text {
            holding: Holding::Personal,
            ..
        } => format!("{PERSONAL}<String>"),
        Shape::Bytes {
            holding: Holding::Public,
            ..
        } => "Vec<u8>".to_owned(),
        Shape::Bytes {
            holding: Holding::Personal,
            ..
        } => format!("{PERSONAL}<Vec<u8>>"),
        Shape::Secret { .. } => SECRET.to_owned(),
        Shape::Descriptor(kind) => format!("crate::wire::{}", upper_camel(kind)),
        Shape::List { item, .. } => format!("Vec<{}>", rust_type(item)),
        Shape::Optional(inner) => format!("Option<{}>", rust_type(inner)),
        Shape::Named(name) => upper_camel(name),
    }
}

/// The bytes a value of `shape` takes in memory, estimated as a 64-bit
/// build lays it out.
fn estimated(shape: &Shape) -> usize {
    match shape {
        Shape::Integer { low, high } => match integer_type(*low, *high) {
            "u8" => 1,
            "u16" => 2,
            "u32" => 4,
            _ => 8,
        },
        Shape::Bool | Shape::Descriptor(_) => 1,
        Shape::Text { .. } | Shape::Bytes { .. } | Shape::Secret { .. } | Shape::List { .. } => 24,
        Shape::Optional(inner) => estimated(inner) + 8,
        Shape::Named(_) => 16,
    }
}

impl<'a> Generator<'a> {
    /// The derives of the record or choice `name`: `Debug` alone where it
    /// holds a secret, which has no `PartialEq` and is never cloned with
    /// its message.
    fn derived(&self, name: &str) -> &'static str {
        if self.secret.contains(name) {
            "#[derive(Debug)]\n"
        } else {
            "#[derive(Debug, Clone, PartialEq, Eq)]\n"
        }
    }

    /// Whether the record `name` is boxed in a choice's enum.
    fn boxed(&self, name: &str) -> bool {
        self.model.record(name).is_some_and(|record| {
            record
                .fields
                .iter()
                .map(|field| estimated(&field.shape))
                .sum::<usize>()
                > BOXED_PAST
        })
    }

    /// `mod.rs`: the digest, the bound and every type.
    fn types(&self, digest: &[u8; 16], schema: &str, most_message: u64) -> String {
        let mut out = heading(schema);
        let _ = writeln!(
            out,
            "//! The types of the protocol, generated from {schema}: the\n\
             //! documentation of each is the schema's comment on its rule.\n"
        );
        out.push_str("mod codec;\n\n");
        out.push_str(
            "/// The FNV-1a of 128 bits of the schema the protocol is generated from:\n\
             /// the first message each side sends, and the only one it reads before\n\
             /// it has compared it with its own.\n",
        );
        let lines: Vec<String> = digest
            .chunks(8)
            .map(|eight| {
                let bytes: Vec<String> = eight.iter().map(|byte| format!("0x{byte:02x}")).collect();
                format!("    {},", bytes.join(", "))
            })
            .collect();
        let _ = writeln!(
            out,
            "pub const SCHEMA_DIGEST: [u8; 16] = [\n{}\n];\n",
            lines.join("\n")
        );
        let _ = writeln!(
            out,
            "/// The most bytes one message takes, encoded: one record of the seam's\n\
             /// socket.\npub const MOST_MESSAGE: usize = {};\n",
            literal(i128::from(most_message))
        );
        for definition in &self.model.definitions {
            let name = upper_camel(&definition.name);
            let otherwise = format!("The rule `{}` of the schema.", definition.name);
            out.push_str(&documented(&definition.documentation, "", &otherwise));
            match &definition.kind {
                Kind::Record(record) => {
                    out.push_str(self.derived(&definition.name));
                    if record.fields.is_empty() {
                        let _ = writeln!(out, "pub struct {name};\n");
                        continue;
                    }
                    let _ = writeln!(out, "pub struct {name} {{");
                    for field in &record.fields {
                        let otherwise = format!("Its `{}`.", field.name);
                        out.push_str(&documented(&field.documentation, "    ", &otherwise));
                        let _ = writeln!(
                            out,
                            "    pub {}: {},",
                            snake(&field.name),
                            rust_type(&field.shape)
                        );
                    }
                    out.push_str("}\n\n");
                }
                Kind::Choice(records) => {
                    out.push_str(self.derived(&definition.name));
                    out.push_str("pub enum ");
                    let _ = writeln!(out, "{name} {{");
                    for record in records {
                        let variant = upper_camel(record);
                        let _ = writeln!(out, "    /// [`{variant}`].");
                        if self.boxed(record) {
                            let _ = writeln!(out, "    {variant}(Box<{variant}>),");
                        } else {
                            let _ = writeln!(out, "    {variant}({variant}),");
                        }
                    }
                    out.push_str("}\n\n");
                }
                Kind::Enumeration(values) => {
                    out.push_str("#[derive(Debug, Clone, Copy, PartialEq, Eq)]\npub enum ");
                    let _ = writeln!(out, "{name} {{");
                    for value in values {
                        let otherwise = format!("`{}`.", value.name);
                        out.push_str(&documented(&value.documentation, "    ", &otherwise));
                        let _ = writeln!(out, "    {},", upper_camel(&value.name));
                    }
                    out.push_str("}\n\n");
                }
            }
        }
        out.push_str("#[cfg(test)]\npub(crate) mod tests;\n");
        trimmed(&out)
    }

    /// The definitions of each part of the codecs, in the schema's order:
    /// each root's, its records among them, then the others'.
    fn parts(&self, roots: &[&str]) -> Vec<(String, Vec<&'a Definition>)> {
        let part_of = |definition: &Definition| {
            roots
                .iter()
                .find(|root| {
                    **root == definition.name
                        || self.model.definition(root).is_some_and(|found| {
                            matches!(&found.kind, Kind::Choice(records) if records.contains(&definition.name))
                        })
                })
                .map_or_else(|| OTHERS.to_owned(), |root| snake(root))
        };
        let mut parts: Vec<(String, Vec<&Definition>)> = roots
            .iter()
            .map(|root| snake(root))
            .chain([OTHERS.to_owned()])
            .map(|part| {
                let definitions = self
                    .model
                    .definitions
                    .iter()
                    .filter(|&definition| part_of(definition) == part)
                    .collect();
                (part, definitions)
            })
            .collect();
        parts.retain(|(_, definitions)| !definitions.is_empty());
        parts
    }

    /// A part of the codecs: each of `definitions`' `wire::Item`.
    fn codec(&self, schema: &str, definitions: &[&Definition]) -> String {
        let mut out = heading(schema);
        let _ = writeln!(
            out,
            "//! The encoding of each of these types: its value written and read,\n\
             //! every bound of the schema checked both ways.\n"
        );
        out.push_str("use atomos_cbor::Value;\n\nuse crate::wire::{self, Item, Malformed, Reading, Unwritable, Writing};\n");
        let mut names = BTreeSet::new();
        for definition in definitions {
            names.insert(upper_camel(&definition.name));
            match &definition.kind {
                Kind::Record(record) => {
                    for field in &record.fields {
                        named_in(&field.shape, &mut names);
                    }
                }
                Kind::Choice(records) => {
                    names.extend(records.iter().map(|record| upper_camel(record)));
                }
                Kind::Enumeration(_) => {}
            }
        }
        let names: Vec<String> = names.into_iter().collect();
        let _ = writeln!(out, "use super::super::{{{}}};\n", names.join(", "));
        for definition in definitions {
            let name = upper_camel(&definition.name);
            let _ = writeln!(out, "impl Item for {name} {{");
            let _ = writeln!(
                out,
                "    const MOST: usize = {};",
                literal(i128::from(definition.most))
            );
            let _ = writeln!(out, "    const DEPTH: u8 = {};\n", definition.depth);
            match &definition.kind {
                Kind::Record(record) => {
                    Self::record_codec(&mut out, &definition.name, record.kind, &record.fields);
                }
                Kind::Choice(records) => self.choice_codec(&mut out, &definition.name, records),
                Kind::Enumeration(values) => enumeration_codec(&mut out, &definition.name, values),
            }
            out.push_str("}\n\n");
        }
        trimmed(&out)
    }

    /// A record's `write` and `read`.
    fn record_codec(out: &mut String, rule: &str, kind: Option<u64>, fields: &[Field]) {
        let count = fields.len() + usize::from(kind.is_some());
        let _ = writeln!(
            out,
            "    fn write(&self, writing: &mut Writing) -> Result<Value, Unwritable> {{"
        );
        let carried = fields.iter().any(|field| carries(&field.shape));
        if !carried {
            out.push_str("        let _ = writing;\n");
        }
        if count == 0 {
            out.push_str("        Ok(Value::Array(Vec::new()))\n    }\n\n");
        } else {
            Self::members_written(out, rule, kind, fields, count);
        }
        let _ = writeln!(
            out,
            "    fn read(value: &Value, reading: &mut Reading) -> Result<Self, Malformed> {{"
        );
        let kind_literal = kind.map_or_else(
            || "None".to_owned(),
            |kind| format!("Some({})", literal(i128::from(kind))),
        );
        if fields.is_empty() {
            let _ = writeln!(
                out,
                "        let _ = reading;\n        wire::record::<{count}>(value, {kind_literal}, \"{rule}\")?;\n        Ok(Self)\n    }}"
            );
            return;
        }
        if !carried {
            out.push_str("        let _ = reading;\n");
        }
        let mut bound = Vec::new();
        if kind.is_some() {
            bound.push("_".to_owned());
        }
        bound.extend(fields.iter().map(|field| snake(&field.name)));
        let _ = writeln!(
            out,
            "        let [{}] = wire::record::<{count}>(value, {kind_literal}, \"{rule}\")?;",
            bound.join(", ")
        );
        out.push_str("        Ok(Self {\n");
        for field in fields {
            let path = format!("{rule}.{}", field.name);
            let field_name = snake(&field.name);
            let _ = writeln!(
                out,
                "            {field_name}: {}?,",
                read_expression(&field.shape, &field_name, &path)
            );
        }
        out.push_str("        })\n    }\n");
    }

    /// The members of a record of `count` written, its `kind` first where
    /// it has one, gathered where a refusal of a later one wipes the ones
    /// written before it, and the record's value made of them.
    fn members_written(
        out: &mut String,
        rule: &str,
        kind: Option<u64>,
        fields: &[Field],
        count: usize,
    ) {
        let _ = writeln!(
            out,
            "        let mut members = wire::Members::with_capacity({count});"
        );
        if let Some(kind) = kind {
            let _ = writeln!(
                out,
                "        members.push(Value::from({}_u64));",
                literal(i128::from(kind))
            );
        }
        for field in fields {
            let path = format!("{rule}.{}", field.name);
            let access = format!("self.{}", snake(&field.name));
            let _ = writeln!(
                out,
                "        members.push({}?);",
                write_expression(&field.shape, &access, false, &path)
            );
        }
        out.push_str("        Ok(members.into_value())\n    }\n\n");
    }

    /// A choice's `write` and `read`: by the record's kind.
    fn choice_codec(&self, out: &mut String, rule: &str, records: &[String]) {
        out.push_str("    fn write(&self, writing: &mut Writing) -> Result<Value, Unwritable> {\n        match self {\n");
        for record in records {
            let _ = writeln!(
                out,
                "            Self::{}(record) => record.write(writing),",
                upper_camel(record)
            );
        }
        out.push_str("        }\n    }\n\n");
        out.push_str(
            "    fn read(value: &Value, reading: &mut Reading) -> Result<Self, Malformed> {\n",
        );
        let _ = writeln!(out, "        match wire::kind(value, \"{rule}\")? {{");
        for record in records {
            let variant = upper_camel(record);
            let kind = self
                .model
                .record(record)
                .and_then(|found| found.kind)
                .unwrap_or_default();
            let made = if self.boxed(record) {
                format!("Box::new({variant}::read(value, reading)?)")
            } else {
                format!("{variant}::read(value, reading)?")
            };
            let _ = writeln!(
                out,
                "            {} => Ok(Self::{variant}({made})),",
                literal(i128::from(kind))
            );
        }
        let _ = writeln!(
            out,
            "            other => Err(Malformed::kind(\"{rule}\", other)),"
        );
        out.push_str("        }\n    }\n");
    }

    /// `tests.rs`: values drawn within their bounds, for the tests.
    fn drawn(&self, schema: &str) -> String {
        let mut out = heading(schema);
        let _ = writeln!(
            out,
            "//! Values of each type drawn from a source of numbers within every\n\
             //! bound of the schema, and one value of each record of a choice:\n\
             //! what the crate's properties and the differential test's vectors\n\
             //! are made of.\n"
        );
        out.push_str("use crate::wire::Source;\n");
        let names: Vec<String> = self
            .model
            .definitions
            .iter()
            .map(|definition| upper_camel(&definition.name))
            .collect();
        let _ = writeln!(out, "use super::{{{}}};\n", names.join(", "));
        out.push_str("/// A value drawn within its bounds.\npub(crate) trait Drawn: Sized {\n    /// A value drawn from `source`.\n    fn drawn(source: &mut Source) -> Self;\n}\n\n");
        out.push_str("/// One value of each record of a choice.\npub(crate) trait Each: Sized {\n    /// One value of each record, in the schema's order, drawn from `source`,\n    /// each message's descriptors counted from 0.\n    fn each(source: &mut Source) -> Vec<Self>;\n}\n\n");
        for definition in &self.model.definitions {
            let name = upper_camel(&definition.name);
            let _ = writeln!(
                out,
                "impl Drawn for {name} {{\n    fn drawn(source: &mut Source) -> Self {{"
            );
            match &definition.kind {
                Kind::Record(record) => {
                    if record.fields.is_empty() {
                        out.push_str("        let _ = source;\n        Self\n");
                    } else {
                        out.push_str("        Self {\n");
                        for field in &record.fields {
                            let _ = writeln!(
                                out,
                                "            {}: {},",
                                snake(&field.name),
                                drawn_expression(&field.shape)
                            );
                        }
                        out.push_str("        }\n");
                    }
                }
                Kind::Choice(records) => {
                    let _ = writeln!(out, "        match source.below({}) {{", records.len());
                    for (index, record) in records.iter().enumerate() {
                        let variant = upper_camel(record);
                        let made = self.made(record);
                        if index + 1 == records.len() {
                            let _ = writeln!(out, "            _ => Self::{variant}({made}),");
                        } else {
                            let _ =
                                writeln!(out, "            {index} => Self::{variant}({made}),");
                        }
                    }
                    out.push_str("        }\n");
                }
                Kind::Enumeration(values) => {
                    let _ = writeln!(out, "        match source.below({}) {{", values.len());
                    for (index, value) in values.iter().enumerate() {
                        let variant = upper_camel(&value.name);
                        if index + 1 == values.len() {
                            let _ = writeln!(out, "            _ => Self::{variant},");
                        } else {
                            let _ = writeln!(out, "            {index} => Self::{variant},");
                        }
                    }
                    out.push_str("        }\n");
                }
            }
            out.push_str("    }\n}\n\n");
            if let Kind::Choice(records) = &definition.kind {
                let _ = writeln!(
                    out,
                    "impl Each for {name} {{\n    fn each(source: &mut Source) -> Vec<Self> {{\n        vec!["
                );
                for record in records {
                    let _ = writeln!(
                        out,
                        "            {{ source.begin_message(); Self::{}({}) }},",
                        upper_camel(record),
                        self.made(record)
                    );
                }
                out.push_str("        ]\n    }\n}\n\n");
            }
        }
        trimmed(&out)
    }

    /// A record of a choice drawn, boxed where its variant is.
    fn made(&self, record: &str) -> String {
        let variant = upper_camel(record);
        if self.boxed(record) {
            format!("Box::new({variant}::drawn(source))")
        } else {
            format!("{variant}::drawn(source)")
        }
    }
}

/// An enumeration's `write` and `read`: its value's number.
fn enumeration_codec(out: &mut String, rule: &str, values: &[Value]) {
    out.push_str("    fn write(&self, writing: &mut Writing) -> Result<Value, Unwritable> {\n        let _ = writing;\n        Ok(Value::from(match self {\n");
    for value in values {
        let _ = writeln!(
            out,
            "            Self::{} => {}_u64,",
            upper_camel(&value.name),
            literal(i128::from(value.number))
        );
    }
    out.push_str("        }))\n    }\n\n");
    out.push_str("    fn read(value: &Value, reading: &mut Reading) -> Result<Self, Malformed> {\n        let _ = reading;\n");
    let _ = writeln!(out, "        match wire::number(value, \"{rule}\")? {{");
    for value in values {
        let _ = writeln!(
            out,
            "            {} => Ok(Self::{}),",
            literal(i128::from(value.number)),
            upper_camel(&value.name)
        );
    }
    let _ = writeln!(
        out,
        "            other => Err(Malformed::value(\"{rule}\", other)),"
    );
    out.push_str("        }\n    }\n");
}

/// The types `shape` names, by their Rust names, into `names`.
fn named_in(shape: &Shape, names: &mut BTreeSet<String>) {
    match shape {
        Shape::Named(name) => {
            names.insert(upper_camel(name));
        }
        Shape::List { item, .. } => named_in(item, names),
        Shape::Optional(inner) => named_in(inner, names),
        Shape::Integer { .. }
        | Shape::Bool
        | Shape::Text { .. }
        | Shape::Bytes { .. }
        | Shape::Secret { .. }
        | Shape::Descriptor(_) => {}
    }
}

/// Whether a value of `shape` is written and read with the message's
/// count of descriptors: a descriptor, or a record, choice or enumeration
/// by its name, whose own `Item` takes the count.
fn carries(shape: &Shape) -> bool {
    match shape {
        Shape::Descriptor(_) | Shape::Named(_) => true,
        Shape::List { item, .. } => carries(item),
        Shape::Optional(inner) => carries(inner),
        Shape::Integer { .. }
        | Shape::Bool
        | Shape::Text { .. }
        | Shape::Bytes { .. }
        | Shape::Secret { .. } => false,
    }
}

/// The expression that writes `access` -- a field of `self` where
/// `borrowed` is false, a reference to a value where it is true -- of
/// `shape`, as a `Result<Value, Unwritable>`; `path` names it in an error.
fn write_expression(shape: &Shape, access: &str, borrowed: bool, path: &str) -> String {
    let copied = if borrowed {
        format!("*{access}")
    } else {
        access.to_owned()
    };
    let referred = if borrowed {
        access.to_owned()
    } else {
        format!("&{access}")
    };
    match shape {
        Shape::Integer { low, high } => format!(
            "wire::write_integer(i128::from({copied}), {}, {}, \"{path}\")",
            literal(i128::from(*low)),
            literal(i128::from(*high))
        ),
        Shape::Bool => format!("Ok::<_, Unwritable>(Value::Bool({copied}))"),
        Shape::Text {
            least,
            most,
            holding,
        } => format!(
            "wire::write_text({}, {}, {}, \"{path}\")",
            held(*holding, &referred, access),
            literal(i128::from(*least)),
            literal(i128::from(*most))
        ),
        Shape::Bytes {
            least,
            most,
            holding,
        } => format!(
            "wire::write_bytes({}, {}, {}, \"{path}\")",
            held(*holding, &referred, access),
            literal(i128::from(*least)),
            literal(i128::from(*most))
        ),
        Shape::Secret { least, most } => format!(
            "wire::write_secret({referred}, {}, {}, \"{path}\")",
            literal(i128::from(*least)),
            literal(i128::from(*most))
        ),
        Shape::Descriptor(_) => format!("writing.descriptor({copied}, \"{path}\")"),
        Shape::List { item, least, most } => format!(
            "wire::write_list({referred}, {}, {}, \"{path}\", |item| {})",
            literal(i128::from(*least)),
            literal(i128::from(*most)),
            write_expression(item, "item", true, path)
        ),
        Shape::Optional(inner) => format!(
            "wire::write_optional({access}.as_ref(), |inner| {})",
            write_expression(inner, "inner", true, path)
        ),
        Shape::Named(_) => format!("{access}.write(writing)"),
    }
}

/// The expression that reads `value`, a `&Value`, as a `Result` of
/// `shape`'s type; `path` names it in an error.
fn read_expression(shape: &Shape, value: &str, path: &str) -> String {
    match shape {
        Shape::Integer { low, high } => format!(
            "wire::read_integer({value}, {}, {}, \"{path}\")",
            literal(i128::from(*low)),
            literal(i128::from(*high))
        ),
        Shape::Bool => format!("wire::read_bool({value}, \"{path}\")"),
        Shape::Text {
            least,
            most,
            holding,
        } => format!(
            "wire::read_text({value}, {}, {}, \"{path}\"){}",
            literal(i128::from(*least)),
            literal(i128::from(*most)),
            personally(*holding)
        ),
        Shape::Bytes {
            least,
            most,
            holding,
        } => format!(
            "wire::read_bytes({value}, {}, {}, \"{path}\"){}",
            literal(i128::from(*least)),
            literal(i128::from(*most)),
            personally(*holding)
        ),
        Shape::Secret { least, most } => format!(
            "wire::read_secret({value}, {}, {}, \"{path}\")",
            literal(i128::from(*least)),
            literal(i128::from(*most))
        ),
        Shape::Descriptor(_) => format!("reading.descriptor({value}, \"{path}\")"),
        Shape::List { item, least, most } => format!(
            "wire::read_list({value}, {}, {}, \"{path}\", |item| {})",
            literal(i128::from(*least)),
            literal(i128::from(*most)),
            read_expression(item, "item", path)
        ),
        Shape::Optional(inner) => format!(
            "wire::read_optional({value}, |inner| {})",
            read_expression(inner, "inner", path)
        ),
        Shape::Named(name) => format!("{}::read({value}, reading)", upper_camel(name)),
    }
}

/// The expression that draws a value of `shape` from `source`.
fn drawn_expression(shape: &Shape) -> String {
    match shape {
        Shape::Integer { low, high } => format!(
            "source.integer({}, {})",
            literal(i128::from(*low)),
            literal(i128::from(*high))
        ),
        Shape::Bool => "source.below(2) == 1".to_owned(),
        Shape::Text {
            least,
            most,
            holding,
        } => personal(
            *holding,
            format!(
                "source.text({}, {})",
                literal(i128::from(*least)),
                literal(i128::from(*most))
            ),
        ),
        Shape::Bytes {
            least,
            most,
            holding,
        } => personal(
            *holding,
            format!(
                "source.bytes({}, {})",
                literal(i128::from(*least)),
                literal(i128::from(*most))
            ),
        ),
        Shape::Secret { least, most } => format!(
            "{SECRET}::from(source.text({}, {}))",
            literal(i128::from(*least)),
            literal(i128::from(*most))
        ),
        Shape::Descriptor(_) => "source.descriptor()".to_owned(),
        Shape::List { item, least, most } => {
            // A named item is drawn by its type's own function, which
            // Clippy would have no closure stand for.
            let item = match &**item {
                Shape::Named(name) => format!("{}::drawn", upper_camel(name)),
                other => format!("|source| {}", drawn_expression(other)),
            };
            format!(
                "source.list({}, {}, {item})",
                literal(i128::from(*least)),
                literal(i128::from(*most)),
            )
        }
        Shape::Optional(inner) => format!(
            "(source.below(2) == 1).then(|| {})",
            drawn_expression(inner)
        ),
        Shape::Named(name) => format!("{}::drawn(source)", upper_camel(name)),
    }
}

/// How a text or bytes of `holding` is handed to the writer: `referred`,
/// a reference to it, where it is public, and a person's through `access`
/// as its type lends it.
fn held(holding: Holding, referred: &str, access: &str) -> String {
    match holding {
        Holding::Public => referred.to_owned(),
        Holding::Personal => format!("{access}.get()"),
    }
}

/// What the reading of a text or bytes of `holding` is followed by: a
/// person's made [`PERSONAL`], a public one taken as it is read.
fn personally(holding: Holding) -> String {
    match holding {
        Holding::Public => String::new(),
        Holding::Personal => format!(".map({PERSONAL}::new)"),
    }
}

/// `drawn`, an expression of a text or bytes of `holding`: a person's made
/// [`PERSONAL`], a public one as it is.
fn personal(holding: Holding, drawn: String) -> String {
    match holding {
        Holding::Public => drawn,
        Holding::Personal => format!("{PERSONAL}::new({drawn})"),
    }
}

/// `text` with one line feed at its end.
fn trimmed(text: &str) -> String {
    let mut text = text.trim_end().to_owned();
    text.push('\n');
    text
}
