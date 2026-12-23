// SPDX-License-Identifier: Apache-2.0

//! The JSON Schema held to the reader, its oracle (decision 0320; never a
//! validator of atomos's own: decision 0119's checker is for CycloneDX
//! alone). A generator of this test's own writes, from a file's schema --
//! the closed subset of keywords the registry emits: `allOf` with a
//! `$ref`, `type`, `properties`, `required`, `additionalProperties`,
//! `items`, `enum`, `maximum`, `not`, `x-atomos-value` and
//! `x-atomos-recommended` -- a document that writes every property the
//! schema reads, each value what atomos recommends where it recommends one
//! and else one its value's reader takes; and from that document, each
//! single violation the schema forbids: a key a closed block does not take,
//! a word outside its set, a value of another type, a count past its most,
//! a required key left out; and each document with one key the schema lets
//! a file leave out left out, which the reader is to read.

use serde_json::Value;

/// One line of a generated document.
#[derive(Debug, Clone)]
pub(crate) struct Line {
    /// Its indentation, in spaces.
    pub(crate) indent: usize,
    /// Its text, after the indentation.
    pub(crate) text: String,
    /// What a violation can be made of it.
    pub(crate) role: Role,
    /// Whether it is the first key of a block the schema closes: a key the
    /// block does not take can be written beside it.
    pub(crate) closes: bool,
    /// Every word of its set, where it holds one of a closed set, the one
    /// it writes first.
    pub(crate) words: Vec<String>,
    /// The most a count it holds may be.
    pub(crate) most: Option<u64>,
    /// Where it is a key its block does not require: the lines it holds
    /// after it.
    pub(crate) optional: Option<usize>,
}

/// What a line of a generated document is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Role {
    /// A value from a closed set of words.
    Word,
    /// A count.
    Count,
    /// `true` or `false`.
    Boolean,
    /// A key its block requires, and the lines it holds after it.
    Required(usize),
    /// Nothing a violation is made of.
    Other,
}

/// The schema's definition `name`.
fn definition<'a>(schema: &'a Value, name: &str) -> &'a Value {
    &schema["definitions"][name]
}

/// The definition a property refers to through its `allOf`.
fn referred(property: &Value) -> Option<&str> {
    property["allOf"][0]["$ref"]
        .as_str()
        .and_then(|reference| reference.strip_prefix("#/definitions/"))
}

/// Every word of a property's closed set, the one atomos recommends
/// first; none for any other value.
fn words_of_property(property: &Value) -> Vec<String> {
    let mut words: Vec<String> = property["enum"].as_array().map_or_else(Vec::new, |words| {
        words
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect()
    });
    if let Some(recommended) = recommendation_of(property)
        && let Some(at) = words.iter().position(|word| word == recommended)
    {
        let word = words.remove(at);
        words.insert(0, word);
    }
    words
}

/// What atomos recommends writing in a property, where it recommends one.
fn recommendation_of(property: &Value) -> Option<&str> {
    property["x-atomos-recommended"].as_str()
}

/// A value its value's reader takes, as YAML writes it -- what atomos
/// recommends, where it recommends one -- and the role of its line.
fn sample(property: &Value) -> (String, Role) {
    if let Some(first) = words_of_property(property).first() {
        return (first.clone(), Role::Word);
    }
    let Some(value) = property["x-atomos-value"].as_str() else {
        return ("a".to_owned(), Role::Other);
    };
    if let Some(recommended) = recommendation_of(property) {
        let role = if value == "boolean" {
            Role::Boolean
        } else {
            Role::Other
        };
        return (recommended.to_owned(), role);
    }
    let (text, role) = match value {
        "boolean" => ("true", Role::Boolean),
        "count" => ("1", Role::Count),
        "size" => ("1GiB", Role::Other),
        "duration" | "limit" => ("1d", Role::Other),
        "distance" => ("100m", Role::Other),
        "degrees" => ("1.5", Role::Other),
        "share" => ("50%", Role::Other),
        "rate" => ("100/s", Role::Other),
        "program" => ("[/usr/bin/true]", Role::Other),
        "secret" => ("vault:entry", Role::Other),
        "protocol" => ("https", Role::Other),
        "chord" => ("Ctrl+Alt+F12", Role::Other),
        _ => ("a", Role::Other),
    };
    (text.to_owned(), role)
}

/// The lines of a block of definition `name` at `indent`: every property
/// the schema reads, a removed key (`not`) left out -- or, with
/// `only_required`, the keys it requires alone, at every level.
pub(crate) fn lines_of_block(
    schema: &Value,
    name: &str,
    indent: usize,
    only_required: bool,
) -> Vec<Line> {
    let definition = definition(schema, name);
    let required: Vec<&str> = definition["required"]
        .as_array()
        .map_or_else(Vec::new, |keys| {
            keys.iter().filter_map(Value::as_str).collect()
        });
    let closed = definition["additionalProperties"] == Value::Bool(false);
    let mut lines = Vec::new();
    let Some(properties) = definition["properties"].as_object() else {
        return lines;
    };
    for (key, property) in properties {
        let needed = required.contains(&key.as_str());
        if property.get("not").is_some() || (only_required && !needed) {
            continue;
        }
        let start = lines.len();
        lines.extend(property_lines(schema, key, property, indent, only_required));
        if lines.len() > start {
            let held = lines.len() - start - 1;
            if needed {
                lines[start].role = Role::Required(held);
            } else {
                lines[start].optional = Some(held);
            }
        }
    }
    if closed && let Some(first) = lines.first_mut() {
        first.closes = true;
    }
    lines
}

/// The lines of one property: its key and what it holds.
fn property_lines(
    schema: &Value,
    key: &str,
    property: &Value,
    indent: usize,
    only_required: bool,
) -> Vec<Line> {
    let line = |text: String, role: Role, words: Vec<String>| Line {
        indent,
        text,
        role,
        closes: false,
        words,
        most: property["maximum"].as_u64(),
        optional: None,
    };
    if let Some(name) = referred(property) {
        let inner = lines_of_block(schema, name, indent + 2, only_required);
        if inner.is_empty() {
            return Vec::new();
        }
        let mut lines = vec![line(format!("{key}:"), Role::Other, Vec::new())];
        lines.extend(inner);
        return lines;
    }
    if property["type"] == "array"
        && let Some(recommended) = recommendation_of(property)
    {
        return vec![line(
            format!("{key}: {recommended}"),
            Role::Other,
            Vec::new(),
        )];
    }
    match property["type"].as_str() {
        Some("array") if property["x-atomos-value"] != "program" => {
            let items = &property["items"];
            let mut lines = vec![line(format!("{key}:"), Role::Other, Vec::new())];
            if let Some(name) = referred(items) {
                let mut entry = lines_of_block(schema, name, indent + 4, only_required);
                if entry.is_empty() {
                    return Vec::new();
                }
                entry[0].indent = indent + 2;
                entry[0].text = format!("- {}", entry[0].text);
                lines.extend(entry);
            } else {
                let (text, role) = sample(items);
                lines.push(Line {
                    indent: indent + 2,
                    text: format!("- {text}"),
                    role,
                    closes: false,
                    words: words_of_property(items),
                    most: items["maximum"].as_u64(),
                    optional: None,
                });
            }
            lines
        }
        Some("object") => {
            let entries = &property["additionalProperties"];
            let mut lines = vec![line(format!("{key}:"), Role::Other, Vec::new())];
            if let Some(name) = referred(entries) {
                let inner = lines_of_block(schema, name, indent + 4, only_required);
                if inner.is_empty() {
                    return Vec::new();
                }
                lines.push(Line {
                    indent: indent + 2,
                    text: "entry:".to_owned(),
                    role: Role::Other,
                    closes: false,
                    words: Vec::new(),
                    most: None,
                    optional: None,
                });
                lines.extend(inner);
            } else {
                let (text, role) = sample(entries);
                lines.push(Line {
                    indent: indent + 2,
                    text: format!("entry: {text}"),
                    role,
                    closes: false,
                    words: words_of_property(entries),
                    most: entries["maximum"].as_u64(),
                    optional: None,
                });
            }
            lines
        }
        _ => {
            let (text, role) = sample(property);
            vec![line(
                format!("{key}: {text}"),
                role,
                words_of_property(property),
            )]
        }
    }
}

/// The document of `lines`.
pub(crate) fn document_of(lines: &[Line]) -> String {
    let mut text = String::new();
    for line in lines {
        text.push_str(&" ".repeat(line.indent));
        text.push_str(&line.text);
        text.push('\n');
    }
    text
}

/// Each single violation of the schema made of `lines`: the document, and
/// the line, from 1, the reader is to refuse it at, or none where the
/// refusal names the key left out.
pub(crate) fn violations(lines: &[Line]) -> Vec<(String, String, Option<usize>)> {
    let mut made = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        let replaced = |text: String| {
            let mut broken = lines.to_vec();
            broken[index].text = text;
            document_of(&broken)
        };
        let prefix = if line.text.starts_with("- ") {
            "- "
        } else {
            ""
        };
        let (key, keyed) = match line.text[prefix.len()..].split_once(':') {
            Some((key, _)) => (key.to_owned(), format!("{prefix}{key}: ")),
            None => ("an entry".to_owned(), prefix.to_owned()),
        };
        if line.closes {
            let mut broken = lines.to_vec();
            let after = index + 1 + held_after(lines, index);
            broken.insert(
                after,
                Line {
                    indent: line.indent + prefix.len(),
                    text: "a_key_no_block_takes: 1".to_owned(),
                    role: Role::Other,
                    closes: false,
                    words: Vec::new(),
                    most: None,
                    optional: None,
                },
            );
            made.push((
                format!("a key the block of `{key}` does not take"),
                document_of(&broken),
                Some(after + 1),
            ));
        }
        match &line.role {
            Role::Word => made.push((
                format!("a word outside the set of `{key}`"),
                replaced(format!("{keyed}a_word_of_no_set")),
                Some(index + 1),
            )),
            Role::Count => {
                made.push((
                    format!("text where `{key}` is a count"),
                    replaced(format!("{keyed}many")),
                    Some(index + 1),
                ));
                let most = line.most.expect("a count's most in its schema");
                made.push((
                    format!("a count past the most `{key}` holds"),
                    replaced(format!("{keyed}{}", u128::from(most) + 1)),
                    Some(index + 1),
                ));
            }
            Role::Boolean => made.push((
                format!("text where `{key}` is true or false"),
                replaced(format!("{keyed}perhaps")),
                Some(index + 1),
            )),
            Role::Required(held) => {
                if let Some(broken) = without_key(lines, index, *held) {
                    made.push((
                        format!("the required `{key}` left out"),
                        document_of(&broken),
                        None,
                    ));
                }
            }
            Role::Other => {}
        }
    }
    made
}

/// Each document with one key its block does not require left out, with
/// what it holds: the key and the document, which the reader is to read.
pub(crate) fn optional_left_out(lines: &[Line]) -> Vec<(String, String)> {
    lines
        .iter()
        .enumerate()
        .filter_map(|(index, line)| {
            let kept = without_key(lines, index, line.optional?)?;
            let key = line.text.trim_start_matches("- ");
            let key = key.split_once(':').map_or(key, |(key, _)| key);
            Some((format!("`{key}` at line {}", index + 1), document_of(&kept)))
        })
        .collect()
}

/// `lines` without the key at `index` and the `held` lines after it --
/// where it begins a list's entry, the entry's next key beginning it -- or
/// none where it is the one key of its block or its entry: the block would
/// be written empty, which the reader takes as the block absent and the
/// check refuses (rules.md D1).
fn without_key(lines: &[Line], index: usize, held: usize) -> Option<Vec<Line>> {
    if alone(lines, index, held) {
        return None;
    }
    let mut kept = lines.to_vec();
    kept.drain(index..=index + held);
    let line = &lines[index];
    if line.text.starts_with("- ") {
        let next = &mut kept[index];
        next.indent = line.indent;
        next.text = format!("- {}", next.text);
    }
    Some(kept)
}

/// Each document that writes, at one line holding a word of a closed set,
/// another word of its set than the first: what the word is and the
/// document.
pub(crate) fn every_word(lines: &[Line]) -> Vec<(String, String)> {
    let mut made = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        let Some((first, others)) = line.words.split_first() else {
            continue;
        };
        for word in others {
            let mut changed = lines.to_vec();
            let text = &line.text;
            let Some(at) = text.rfind(first.as_str()) else {
                continue;
            };
            changed[index].text = format!("{}{word}", &text[..at]);
            made.push((
                format!("`{word}` at line {}", index + 1),
                document_of(&changed),
            ));
        }
    }
    made
}

/// Whether the key at `index`, holding `held` lines, is the one key of
/// its block or of its list's entry.
fn alone(lines: &[Line], index: usize, held: usize) -> bool {
    let line = &lines[index];
    let at = column(line);
    let first = line.text.starts_with("- ") || index == 0 || column(&lines[index - 1]) < at;
    let last = lines
        .get(index + held + 1)
        .is_none_or(|next| next.indent < at && (column(next) < at || next.text.starts_with("- ")));
    first && last
}

/// The column a line's key stands at: after the `- ` that begins a list's
/// entry, where it begins one.
fn column(line: &Line) -> usize {
    if line.text.starts_with("- ") {
        line.indent + 2
    } else {
        line.indent
    }
}

/// How many lines after the line at `index` a key of its holds.
fn held_after(lines: &[Line], index: usize) -> usize {
    let indent = lines[index].indent;
    lines[index + 1..]
        .iter()
        .take_while(|line| line.indent > indent)
        .count()
}
