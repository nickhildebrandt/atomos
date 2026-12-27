// SPDX-License-Identifier: Apache-2.0

//! A schema read from its documents: every keyword JSON Schema draft 7
//! gives that CycloneDX's schemas use, and nothing else; and the same
//! keywords in JSON Schema 2020-12, the dialect of the release document's
//! schema (decision 0314).
//!
//! A document is read in the dialect its `$schema` names, draft 7's or
//! 2020-12's; one that names none, in the first document's, and a first
//! document that names none, in draft 7. 2020-12 keeps its definitions
//! under `$defs`, and refuses `definitions` as a word it does not know.
//! Its `items` is one schema, the one form of draft 7's the reader holds:
//! the list of schemas, which 2020-12 writes `prefixItems`, is refused in
//! both. Its `format` is an annotation unless a vocabulary says otherwise,
//! and this checker asserts every format it reads: a 2020-12 schema that
//! names one is refused, rather than held to more than it says. And a
//! `$ref` applies the schema it names beside every other keyword of its
//! schema (2020-12, core section 8.2.3.1), where draft 7 passes over every
//! other keyword beside a `$ref` (draft 7, core section 8.3); in both the
//! reader still refuses a keyword it does not know there.
//!
//! A keyword the reader does not hold is refused by name, wherever it
//! stands -- an unreferenced definition included -- never passed over as
//! both dialects pass over a word they do not know: a schema that asked
//! for something this checker cannot do would otherwise be held to less
//! than it says. Annotations, which assert nothing, are read and passed
//! over.
//!
//! Every document but the first is found by its `$id`, and a `$ref` is
//! resolved against the `$id` of the document it stands in (RFC 3986,
//! section 5.2): a reference to another document, a JSON pointer into one
//! (RFC 6901), or both.

use std::collections::HashMap;

use atomos_json::{Map, Value};

use crate::format::Format;
use crate::pattern::Pattern;
use crate::schema::{Assertion, Check, Node, Schema, Type};

/// The meta-schema of JSON Schema draft 7, as a document names it.
const DRAFT_7: &str = "http://json-schema.org/draft-07/schema#";

/// The meta-schema of JSON Schema 2020-12, as a document names it.
const DRAFT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";

/// The dialect of JSON Schema a document is read in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Dialect {
    /// Draft 7.
    Draft7,
    /// 2020-12.
    Draft2020_12,
}

impl Dialect {
    /// The dialect whose meta-schema `meta_schema` is, if it is one.
    fn named(meta_schema: &str) -> Option<Self> {
        match meta_schema {
            DRAFT_7 => Some(Self::Draft7),
            DRAFT_2020_12 => Some(Self::Draft2020_12),
            _ => None,
        }
    }

    /// The keyword the dialect keeps its definitions under.
    const fn definitions(self) -> &'static str {
        match self {
            Self::Draft7 => "definitions",
            Self::Draft2020_12 => "$defs",
        }
    }
}

/// The keywords that assert nothing.
const ANNOTATIONS: [&str; 7] = [
    "$comment",
    "title",
    "description",
    "default",
    "examples",
    "deprecated",
    // CycloneDX's own: a description of each of an `enum`'s values.
    "meta:enum",
];

/// How long a chain of schemas applied in place may be -- `$ref`,
/// `allOf`, `anyOf`, `oneOf`, `not`, `if`, `then`, `else` -- before the
/// next property or item is reached. CycloneDX's longest is a few.
pub const DEPTH: usize = 32;

/// Why a schema could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A document is no JSON.
    #[error("schema document {document} is no JSON")]
    Json {
        /// Its place among the documents, from 1.
        document: usize,
        /// What the JSON reader said.
        #[source]
        source: atomos_json::Error,
    },
    /// A document names another meta-schema than draft 7's or 2020-12's.
    #[error("{at} names the meta-schema {found}, neither JSON Schema draft 7's nor 2020-12's")]
    Draft {
        /// Where.
        at: String,
        /// What it names.
        found: String,
    },
    /// A document other than the first has no `$id`, by which a `$ref`
    /// could find it.
    #[error("schema document {document} has no $id, so no reference can find it")]
    Unidentified {
        /// Its place among the documents, from 1.
        document: usize,
    },
    /// Two documents have one `$id`.
    #[error("two schema documents are {identifier}")]
    Twice {
        /// The identifier.
        identifier: String,
    },
    /// A keyword the reader does not hold.
    #[error(
        "{at} holds the keyword {keyword}, which this checker does not hold in the \
         document's dialect"
    )]
    Keyword {
        /// Where.
        at: String,
        /// The keyword.
        keyword: String,
    },
    /// A keyword whose value is not what JSON Schema says it is.
    #[error("{at} gives {keyword} a value JSON Schema does not take: {expected}")]
    Value {
        /// Where.
        at: String,
        /// The keyword.
        keyword: String,
        /// What its value must be.
        expected: &'static str,
    },
    /// A format the checker does not hold.
    #[error("{at} names the format {format}, which this checker does not hold")]
    Format {
        /// Where.
        at: String,
        /// The format.
        format: String,
    },
    /// A pattern ECMA-262 refuses, or that this checker does not hold.
    #[error("{at} holds the pattern {pattern}, refused: {what} at character {character}")]
    Pattern {
        /// Where.
        at: String,
        /// The pattern.
        pattern: String,
        /// What was refused in it.
        what: &'static str,
        /// Where in it, counted in characters from 0.
        character: usize,
    },
    /// A `$ref` that names no schema of the documents.
    #[error("{at} refers to {reference}, which is no schema of the documents")]
    Unresolved {
        /// Where.
        at: String,
        /// The reference.
        reference: String,
    },
    /// Schemas that apply each other in place, round in a circle: a check
    /// would never end.
    #[error("{at} applies itself in place, through $ref or a combination")]
    Cycle {
        /// Where.
        at: String,
    },
    /// A chain of schemas applied in place longer than [`DEPTH`].
    #[error("{at} begins a chain of more than {DEPTH} schemas applied in place")]
    Deep {
        /// Where.
        at: String,
    },
}

/// A document of the schema: its identifier, its dialect and its value.
struct Document {
    /// Its `$id`, without a fragment; empty for a first document without.
    identifier: String,
    /// The dialect it is read in.
    dialect: Dialect,
    /// The document.
    value: Value,
}

/// The reader's state: the nodes made, each place's, and the references
/// still to be resolved.
#[derive(Default)]
struct Reader {
    /// The nodes, in the order they were made.
    nodes: Vec<Node>,
    /// The node of each place: its document and its JSON pointer.
    placed: HashMap<(usize, String), usize>,
    /// Each `$ref`'s node, document and reference, to be resolved once
    /// every place is read.
    references: Vec<(usize, usize, String)>,
}

/// Reads a schema: `root`, the document a check starts at, and
/// `referenced`, the documents a `$ref` names by their `$id`.
///
/// # Errors
///
/// [`Error`] for a document that is no JSON or no schema of draft 7 or
/// 2020-12, for a keyword, a format or a pattern this checker does not
/// hold, for a reference that names nothing, and for schemas that would
/// apply each other in place for ever or too deep.
pub fn read(root: &str, referenced: &[&str]) -> Result<Schema, Error> {
    let mut documents = Vec::with_capacity(referenced.len() + 1);
    for (index, text) in [root].iter().chain(referenced).enumerate() {
        let value: Value = atomos_json::from_str(text).map_err(|source| Error::Json {
            document: index + 1,
            source,
        })?;
        let identifier = match value.get("$id") {
            Some(Value::String(identifier)) => {
                identifier.split('#').next().unwrap_or("").to_owned()
            }
            Some(_) => {
                return Err(Error::Value {
                    at: format!("schema document {}", index + 1),
                    keyword: "$id".to_owned(),
                    expected: "a string",
                });
            }
            None if index == 0 => String::new(),
            None => {
                return Err(Error::Unidentified {
                    document: index + 1,
                });
            }
        };
        if !identifier.is_empty()
            && documents
                .iter()
                .any(|known: &Document| known.identifier == identifier)
        {
            return Err(Error::Twice { identifier });
        }
        // Known before any keyword is read: what a keyword means depends
        // on it, and a map keeps `$defs` before `$schema`.
        let dialect = match value.get("$schema") {
            Some(named) => named
                .as_str()
                .and_then(Dialect::named)
                .ok_or_else(|| Error::Draft {
                    at: format!("{identifier}#"),
                    found: named.to_string(),
                })?,
            None => documents
                .first()
                .map_or(Dialect::Draft7, |first: &Document| first.dialect),
        };
        documents.push(Document {
            identifier,
            dialect,
            value,
        });
    }
    let mut reader = Reader::default();
    for (index, document) in documents.iter().enumerate() {
        reader.place(&documents, index, String::new(), &document.value)?;
    }
    while let Some((node, document, reference)) = reader.references.pop() {
        let target = reader.resolve(&documents, document, &reference, node)?;
        let checks = &mut reader.nodes[node].checks;
        match documents[document].dialect {
            // In place of every other keyword beside it (draft 7, core
            // section 8.3).
            Dialect::Draft7 => *checks = vec![Check::Reference(target)],
            // Beside every other keyword, each applied (2020-12, core
            // section 8.2.3.1).
            Dialect::Draft2020_12 => checks.push(Check::Reference(target)),
        }
    }
    let schema = Schema {
        nodes: reader.nodes,
    };
    bounded(&schema)?;
    Ok(schema)
}

impl Reader {
    /// The node of the schema at `pointer` in document `document`, read
    /// and every schema inside it with it.
    fn place(
        &mut self,
        documents: &[Document],
        document: usize,
        pointer: String,
        value: &Value,
    ) -> Result<usize, Error> {
        if let Some(&node) = self.placed.get(&(document, pointer.clone())) {
            return Ok(node);
        }
        let node = self.nodes.len();
        let at = format!("{}#{pointer}", documents[document].identifier);
        self.nodes.push(Node {
            at: at.clone(),
            checks: Vec::new(),
        });
        let checks = match value {
            Value::Bool(true) => Vec::new(),
            Value::Bool(false) => vec![Check::Asserted(Assertion::Never)],
            Value::Object(keywords) => {
                self.keywords(documents, document, &pointer, &at, node, keywords)?
            }
            _ => {
                return Err(Error::Value {
                    at,
                    keyword: "a schema".to_owned(),
                    expected: "an object or a boolean",
                });
            }
        };
        self.nodes[node].checks = checks;
        // Placed once read: a place reaches no place inside itself but
        // through a `$ref`, and those are resolved after every place is read.
        self.placed.insert((document, pointer), node);
        Ok(node)
    }

    /// The checks of an object schema.
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per keyword the reader holds, each a few lines"
    )]
    fn keywords(
        &mut self,
        documents: &[Document],
        document: usize,
        pointer: &str,
        at: &str,
        node: usize,
        keywords: &Map<String, Value>,
    ) -> Result<Vec<Check>, Error> {
        let wrong = |keyword: &str, expected: &'static str| Error::Value {
            at: at.to_owned(),
            keyword: keyword.to_owned(),
            expected,
        };
        let below = |keyword: &str| format!("{pointer}/{}", escaped(keyword));
        let dialect = documents[document].dialect;
        let mut checks = Vec::new();
        for (keyword, value) in keywords {
            let check = match keyword.as_str() {
                "$schema" => {
                    // At a document's root it named the dialect, read
                    // with the document.
                    if !pointer.is_empty() {
                        return Err(Error::Keyword {
                            at: at.to_owned(),
                            keyword: "$schema below a document's root".to_owned(),
                        });
                    }
                    continue;
                }
                "$id" => {
                    if !pointer.is_empty() {
                        return Err(Error::Keyword {
                            at: at.to_owned(),
                            keyword: "$id below a document's root".to_owned(),
                        });
                    }
                    continue;
                }
                "$ref" => {
                    let reference = value.as_str().ok_or_else(|| wrong(keyword, "a string"))?;
                    self.references.push((node, document, reference.to_owned()));
                    continue;
                }
                // `definitions` in draft 7, `$defs` in 2020-12; the other
                // word is refused as one the dialect does not know.
                word if word == dialect.definitions() => {
                    let definitions = value
                        .as_object()
                        .ok_or_else(|| wrong(keyword, "an object of schemas"))?;
                    for (name, definition) in definitions {
                        self.place(
                            documents,
                            document,
                            format!("{}/{}", below(keyword), escaped(name)),
                            definition,
                        )?;
                    }
                    continue;
                }
                "type" => Check::Asserted(Assertion::Types(match value {
                    Value::String(word) => {
                        vec![Type::named(word).ok_or_else(|| wrong(keyword, "a type's name"))?]
                    }
                    Value::Array(words) if !words.is_empty() => words
                        .iter()
                        .map(|word| word.as_str().and_then(Type::named))
                        .collect::<Option<Vec<Type>>>()
                        .ok_or_else(|| wrong(keyword, "types' names"))?,
                    _ => return Err(wrong(keyword, "a type's name or a list of them")),
                })),
                "enum" => Check::Asserted(Assertion::OneOfValues(
                    value
                        .as_array()
                        .filter(|values| !values.is_empty())
                        .ok_or_else(|| wrong(keyword, "a list of values"))?
                        .clone(),
                )),
                "const" => Check::Asserted(Assertion::Constant(value.clone())),
                "properties" => {
                    let properties = value
                        .as_object()
                        .ok_or_else(|| wrong(keyword, "an object of schemas"))?;
                    let mut placed = Vec::with_capacity(properties.len());
                    for (name, property) in properties {
                        let child = self.place(
                            documents,
                            document,
                            format!("{}/{}", below(keyword), escaped(name)),
                            property,
                        )?;
                        placed.push((name.clone(), child));
                    }
                    Check::Properties(placed)
                }
                "additionalProperties" => Check::Additional {
                    named: keywords
                        .get("properties")
                        .and_then(Value::as_object)
                        .map_or_else(Vec::new, |properties| properties.keys().cloned().collect()),
                    node: self.place(documents, document, below(keyword), value)?,
                },
                "required" => Check::Asserted(Assertion::Required(
                    value
                        .as_array()
                        .and_then(|names| {
                            names
                                .iter()
                                .map(|name| name.as_str().map(str::to_owned))
                                .collect()
                        })
                        .ok_or_else(|| wrong(keyword, "a list of names"))?,
                )),
                "items" => {
                    if value.is_array() {
                        return Err(Error::Keyword {
                            at: at.to_owned(),
                            keyword: "items as a list of schemas".to_owned(),
                        });
                    }
                    Check::Items(self.place(documents, document, below(keyword), value)?)
                }
                "minItems" => Check::Asserted(Assertion::MinimumItems(
                    counted(value).ok_or_else(|| wrong(keyword, "a count"))?,
                )),
                "uniqueItems" => match value {
                    Value::Bool(true) => Check::Asserted(Assertion::UniqueItems),
                    Value::Bool(false) => continue,
                    _ => return Err(wrong(keyword, "a boolean")),
                },
                "minLength" => Check::Asserted(Assertion::MinimumLength(
                    counted(value).ok_or_else(|| wrong(keyword, "a count"))?,
                )),
                "maxLength" => Check::Asserted(Assertion::MaximumLength(
                    counted(value).ok_or_else(|| wrong(keyword, "a count"))?,
                )),
                "pattern" => {
                    let source = value.as_str().ok_or_else(|| wrong(keyword, "a string"))?;
                    let pattern = Pattern::read(source).map_err(|refused| Error::Pattern {
                        at: at.to_owned(),
                        pattern: source.to_owned(),
                        what: refused.what,
                        character: refused.at,
                    })?;
                    Check::Asserted(Assertion::Pattern(Box::new(pattern), source.to_owned()))
                }
                "minimum" => Check::Asserted(Assertion::Minimum(
                    value
                        .as_number()
                        .ok_or_else(|| wrong(keyword, "a number"))?
                        .clone(),
                )),
                "maximum" => Check::Asserted(Assertion::Maximum(
                    value
                        .as_number()
                        .ok_or_else(|| wrong(keyword, "a number"))?
                        .clone(),
                )),
                "format" => {
                    // An annotation in 2020-12 (validation section 7.2.1),
                    // which this checker would assert.
                    if dialect == Dialect::Draft2020_12 {
                        return Err(Error::Keyword {
                            at: at.to_owned(),
                            keyword: "format as 2020-12's annotation".to_owned(),
                        });
                    }
                    let word = value.as_str().ok_or_else(|| wrong(keyword, "a string"))?;
                    Check::Asserted(Assertion::Format(word.parse::<Format>().map_err(
                        |unknown| Error::Format {
                            at: at.to_owned(),
                            format: unknown.0,
                        },
                    )?))
                }
                "allOf" | "anyOf" | "oneOf" => {
                    let schemas = value
                        .as_array()
                        .filter(|schemas| !schemas.is_empty())
                        .ok_or_else(|| wrong(keyword, "a list of schemas"))?;
                    let mut placed = Vec::with_capacity(schemas.len());
                    for (index, schema) in schemas.iter().enumerate() {
                        placed.push(self.place(
                            documents,
                            document,
                            format!("{}/{index}", below(keyword)),
                            schema,
                        )?);
                    }
                    match keyword.as_str() {
                        "allOf" => Check::AllOf(placed),
                        "anyOf" => Check::AnyOf(placed),
                        _ => Check::OneOf(placed),
                    }
                }
                "not" => Check::Not(self.place(documents, document, below(keyword), value)?),
                "if" => Check::Conditional {
                    condition: self.place(documents, document, below(keyword), value)?,
                    then: match keywords.get("then") {
                        Some(then) => Some(self.place(documents, document, below("then"), then)?),
                        None => None,
                    },
                    otherwise: match keywords.get("else") {
                        Some(otherwise) => {
                            Some(self.place(documents, document, below("else"), otherwise)?)
                        }
                        None => None,
                    },
                },
                "then" | "else" => {
                    // Read with their `if`; without one, read and passed over
                    // (draft 7, validation section 6.6; 2020-12, core section
                    // 10.2.2).
                    if !keywords.contains_key("if") {
                        self.place(documents, document, below(keyword), value)?;
                    }
                    continue;
                }
                annotation if ANNOTATIONS.contains(&annotation) => continue,
                _ => {
                    return Err(Error::Keyword {
                        at: at.to_owned(),
                        keyword: keyword.clone(),
                    });
                }
            };
            checks.push(check);
        }
        Ok(checks)
    }

    /// The node `reference` names, written in document `document` by node
    /// `from`.
    fn resolve(
        &mut self,
        documents: &[Document],
        document: usize,
        reference: &str,
        from: usize,
    ) -> Result<usize, Error> {
        let unresolved = || Error::Unresolved {
            at: self.nodes[from].at.clone(),
            reference: reference.to_owned(),
        };
        let (address, fragment) = reference.split_once('#').unwrap_or((reference, ""));
        let target = if address.is_empty() {
            document
        } else {
            let base = &documents[document].identifier;
            let absolute = if address.contains(':') {
                address.to_owned()
            } else if address.starts_with(['/', '?']) || address.contains("./") {
                // Paths from the root, dot segments and queries: CycloneDX
                // writes none, and this reader resolves none.
                return Err(unresolved());
            } else {
                format!(
                    "{}{address}",
                    &base[..base.rfind('/').map_or(0, |slash| slash + 1)]
                )
            };
            documents
                .iter()
                .position(|candidate| candidate.identifier == absolute)
                .ok_or_else(unresolved)?
        };
        if !(fragment.is_empty() || fragment.starts_with('/')) {
            return Err(unresolved());
        }
        let pointer = decoded(fragment).ok_or_else(unresolved)?;
        if let Some(&node) = self.placed.get(&(target, pointer.clone())) {
            return Ok(node);
        }
        // A place no structure of the document reads as a schema: read it
        // as one now, if there is something there.
        let value = documents[target]
            .value
            .pointer(&pointer)
            .ok_or_else(unresolved)?;
        self.place(documents, target, pointer, value)
    }
}

/// A JSON pointer's step for `name` (RFC 6901, section 3).
fn escaped(name: &str) -> String {
    name.replace('~', "~0").replace('/', "~1")
}

/// A count a keyword gives: a non-negative integer, written with a
/// fraction of nought or without (`2` and `2.0`, as draft 6 on reads it).
fn counted(value: &Value) -> Option<u64> {
    if let Some(count) = value.as_u64() {
        return Some(count);
    }
    let float = value.as_f64()?;
    // 2^64, the first float beyond u64's range.
    let beyond = 18_446_744_073_709_551_616.0;
    if float.fract() != 0.0 || !(0.0..beyond).contains(&float) {
        return None;
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a whole float in u64's range, checked above"
    )]
    Some(float as u64)
}

/// A fragment's JSON pointer with its percent-encoding taken away (RFC
/// 6901, section 6); none where an encoding is broken.
fn decoded(fragment: &str) -> Option<String> {
    let bytes = fragment.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let digits = bytes.get(index + 1..index + 3)?;
            if !digits.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            decoded.push(u8::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()?);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(decoded).ok()
}

/// The schema, refused where its in-place applications run round in a
/// circle or longer than [`DEPTH`]: for each node, the longest chain of
/// nodes it applies in place, by a walk that keeps its own stack.
fn bounded(schema: &Schema) -> Result<(), Error> {
    let in_place = |node: usize| -> Vec<usize> {
        let mut applied = Vec::new();
        for check in &schema.nodes[node].checks {
            match check {
                Check::Reference(target) | Check::Not(target) => applied.push(*target),
                Check::AllOf(targets) | Check::AnyOf(targets) | Check::OneOf(targets) => {
                    applied.extend(targets);
                }
                Check::Conditional {
                    condition,
                    then,
                    otherwise,
                } => {
                    applied.push(*condition);
                    applied.extend(then.iter().chain(otherwise));
                }
                _ => {}
            }
        }
        applied
    };
    // The depth of each node whose walk is done, and which are on the walk.
    let mut depths: Vec<Option<usize>> = vec![None; schema.nodes.len()];
    let mut walking = vec![false; schema.nodes.len()];
    for start in 0..schema.nodes.len() {
        if depths[start].is_some() {
            continue;
        }
        walking[start] = true;
        let mut stack = vec![(start, 0usize)];
        while let Some(&mut (node, ref mut next)) = stack.last_mut() {
            let applied = in_place(node);
            if let Some(&child) = applied.get(*next) {
                *next += 1;
                if walking[child] {
                    return Err(Error::Cycle {
                        at: schema.nodes[child].at.clone(),
                    });
                }
                if depths[child].is_none() {
                    walking[child] = true;
                    stack.push((child, 0));
                }
                continue;
            }
            // Every node it applies is walked by now.
            let depth = 1 + applied
                .iter()
                .filter_map(|child| depths[*child])
                .max()
                .unwrap_or(0);
            if depth > DEPTH {
                return Err(Error::Deep {
                    at: schema.nodes[node].at.clone(),
                });
            }
            depths[node] = Some(depth);
            walking[node] = false;
            stack.pop();
        }
    }
    Ok(())
}
