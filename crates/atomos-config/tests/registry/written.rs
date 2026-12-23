// SPDX-License-Identifier: Apache-2.0

//! The JSON Schema's violations made of the documents people write: the
//! reference project (`docs/schema/reference`) and every example
//! (`examples/`). Each line of one that writes a key is found in the
//! registry by its path -- a list's entries share their list's path, a
//! map's entries are named by the file and stand for its block -- and one
//! violation at a time is made of it: a word outside its set, text for a
//! count or a truth value, a count past the most its type holds, a key the
//! block does not take beside the block's first, a required key left out.
//! A line the registry cannot place -- inside a variable's value, which is
//! whatever YAML holds -- is passed over, and so is every line below it.

use std::collections::BTreeMap;
use std::path::PathBuf;

use atomos_config::schema::registry::{Block, Field, File, Shape, Value, registry};

/// Every document people write that the test reads: the file it is, and
/// its path.
pub(crate) fn written_documents() -> Vec<(File, PathBuf)> {
    let here = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut directories = vec![here.join("../../docs/schema/reference")];
    let mut examples: Vec<PathBuf> = std::fs::read_dir(here.join("../../examples"))
        .expect("the examples")
        .map(|entry| entry.expect("an example").path())
        .filter(|path| path.is_dir())
        .collect();
    examples.sort();
    directories.extend(examples);
    let mut documents = Vec::new();
    for directory in directories {
        let mut names: Vec<String> = std::fs::read_dir(&directory)
            .expect("a directory of documents")
            .map(|entry| {
                entry
                    .expect("a document")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        for name in names {
            if name == "atomos.project.yaml" {
                documents.push((File::Project, directory.join(name)));
            } else if name.ends_with(".atomos.yaml") {
                documents.push((File::Machine, directory.join(name)));
            }
        }
    }
    documents
}

/// One line of a document that writes a key.
struct Keyed<'a> {
    /// Its index among the document's lines.
    index: usize,
    /// The column its key begins at: its indentation, and a list entry's
    /// `- ` after it.
    column: usize,
    /// Whether it begins a list's entry.
    entry: bool,
    /// The value written after its key on the line, its comment left
    /// out; empty for a key whose value is on the lines below it.
    value: &'a str,
    /// The index of the first line after what it holds.
    end: usize,
}

/// The line at `index` read as a key's, where it is one.
fn keyed(lines: &[&str], index: usize) -> Option<(usize, bool, String, String)> {
    let line = lines[index];
    let indent = line.len() - line.trim_start_matches(' ').len();
    let rest = &line[indent..];
    let (entry, after) = match rest.strip_prefix("- ") {
        Some(after) => (true, after),
        None => (false, rest),
    };
    let key: String = after
        .chars()
        .take_while(|character| {
            character.is_ascii_lowercase() || character.is_ascii_digit() || *character == '_'
        })
        .collect();
    let tail = after[key.len()..].strip_prefix(':')?;
    if key.is_empty() || !(tail.is_empty() || tail.starts_with(' ')) {
        return None;
    }
    let value = tail
        .split_once(" #")
        .map_or(tail, |(value, _)| value)
        .trim();
    Some((
        indent + if entry { 2 } else { 0 },
        entry,
        key,
        value.to_owned(),
    ))
}

/// Whether a line holds no YAML: blank, or a comment alone.
fn blank(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed.is_empty() || trimmed.starts_with('#')
}

/// The indentation of a line.
fn indentation(line: &str) -> usize {
    line.len() - line.trim_start_matches(' ').len()
}

/// Where a key stands: what holds it.
#[derive(Clone)]
enum Frame {
    /// A field, at its path.
    Field(&'static Field, String),
    /// A map's entry, named by the file: its keys are the fields of the
    /// map's block, under the map's path.
    Entries(String),
    /// Somewhere the registry does not reach: a value of any shape.
    Beyond,
}

/// The block whose keys a frame holds, where it holds a block's.
fn frame_block(frame: Option<&Frame>, file: File) -> Option<&'static Block> {
    let shape = match frame {
        None => return Some(file.root()),
        Some(Frame::Field(field, _)) => field.shape,
        Some(Frame::Entries(path)) => {
            let fields = fields_of(file);
            let field = fields.get(path.as_str())?;
            let Shape::Map(inner) = field.shape else {
                return None;
            };
            *inner
        }
        Some(Frame::Beyond) => return None,
    };
    match shape {
        Shape::Block(block) => Some(block),
        Shape::List(Shape::Block(block)) => Some(block),
        _ => None,
    }
}

/// Every field of `file`, by its path.
fn fields_of(file: File) -> BTreeMap<String, &'static Field> {
    registry()
        .paths(file)
        .into_iter()
        .map(|path| (path.path, path.field))
        .collect()
}

/// `lines` joined into a document.
fn document_of_lines(lines: &[String]) -> String {
    let mut text = lines.join("\n");
    text.push('\n');
    text
}

/// Each single violation of the schema made of `text`, read as `file`:
/// what it is, the document, and the line, from 1, the reader is to refuse
/// it at -- none where the refusal names a key left out.
pub(crate) fn violations_of(file: File, text: &str) -> Vec<(String, String, Option<u64>)> {
    let fields = fields_of(file);
    let lines: Vec<&str> = text.lines().collect();
    let owned: Vec<String> = lines.iter().map(|line| (*line).to_owned()).collect();
    let mut stack: Vec<(usize, Frame, usize)> = Vec::new();
    let mut opened: Vec<usize> = Vec::new();
    let mut made = Vec::new();
    for index in 0..lines.len() {
        if blank(lines[index]) {
            continue;
        }
        let Some((column, entry, key, value)) = keyed(&lines, index) else {
            continue;
        };
        while stack.last().is_some_and(|(at, _, _)| *at >= column) {
            stack.pop();
        }
        let parent = stack.last().map(|(_, frame, _)| frame.clone());
        // The line the block holding this key began at, the file's top
        // for the root's.
        let holder = stack.last().map_or(usize::MAX, |(_, _, line)| *line);
        let Some(end) = (index + 1..=lines.len()).find(|next| {
            *next == lines.len() || (!blank(lines[*next]) && indentation(lines[*next]) <= column)
        }) else {
            continue;
        };
        let path = match &parent {
            None => Some(key.clone()),
            Some(Frame::Field(field, path)) => {
                if matches!(field.shape, Shape::Map(_)) {
                    stack.push((column, Frame::Entries(path.clone()), index));
                    continue;
                }
                Some(format!("{path}.{key}"))
            }
            Some(Frame::Entries(path)) => Some(format!("{path}.{key}")),
            Some(Frame::Beyond) => None,
        };
        let Some((path, field)) = path.and_then(|path| {
            fields
                .get(path.as_str())
                .copied()
                .map(|field| (path, field))
        }) else {
            stack.push((column, Frame::Beyond, index));
            continue;
        };
        let line = Keyed {
            index,
            column,
            entry,
            value: &value,
            end,
        };
        made.extend(value_violations(&owned, &line, &path, field));
        if let Some(block) = frame_block(parent.as_ref(), file)
            && block.closed
            && !opened.contains(&holder)
        {
            opened.push(holder);
            let mut broken = owned.clone();
            broken.insert(
                line.end,
                format!("{}a_key_no_block_takes: 1", " ".repeat(line.column)),
            );
            made.push((
                format!("a key the block of `{path}` does not take"),
                document_of_lines(&broken),
                Some(u64::try_from(line.end + 1).expect("a line")),
            ));
        }
        let siblings = siblings(&lines, index, column, entry);
        if field.required() && !line.entry && siblings > 0 {
            let mut broken = owned.clone();
            broken.drain(line.index..line.end);
            made.push((
                format!("the required `{path}` left out"),
                document_of_lines(&broken),
                None,
            ));
        }
        stack.push((column, Frame::Field(field, path), index));
    }
    made
}

/// How many keys besides the one at `index`, at `column`, the block that
/// holds it writes: up to the entry it is in, where it is in one, and on to
/// the next entry or the block's end.
fn siblings(lines: &[&str], index: usize, column: usize, entry: bool) -> usize {
    let mut count = 0;
    if !entry {
        for before in (0..index).rev() {
            if blank(lines[before]) {
                continue;
            }
            match keyed(lines, before) {
                Some((at, starts, _, _)) if at == column => {
                    count += 1;
                    if starts {
                        break;
                    }
                }
                _ if indentation(lines[before]) < column => break,
                _ => {}
            }
        }
    }
    for after in index + 1..lines.len() {
        if blank(lines[after]) {
            continue;
        }
        match keyed(lines, after) {
            Some((at, false, _, _)) if at == column => count += 1,
            Some((at, true, _, _)) if at == column => break,
            _ if indentation(lines[after]) < column => break,
            _ => {}
        }
    }
    count
}

/// The violations of the value written on `line`, of the field at `path`.
fn value_violations(
    lines: &[String],
    line: &Keyed<'_>,
    path: &str,
    field: &Field,
) -> Vec<(String, String, Option<u64>)> {
    let value = line.value;
    if value.is_empty() || value.starts_with(['[', '{', '"', '\'', '|', '>', '&', '*']) {
        return Vec::new();
    }
    let replaced = |instead: &str| {
        let mut broken = lines.to_vec();
        let written = &broken[line.index];
        // The value after its key's colon: its comment may name it too.
        let colon = written.find(':').expect("a key's colon");
        let at = colon + written[colon..].find(value).expect("the value on its line");
        broken[line.index] = format!(
            "{}{instead}{}",
            &written[..at],
            &written[at + value.len()..]
        );
        document_of_lines(&broken)
    };
    let at = Some(u64::try_from(line.index + 1).expect("a line"));
    match field.shape {
        Shape::Value(Value::Word(_)) => vec![(
            format!("a word outside the set of `{path}`"),
            replaced("a_word_of_no_set"),
            at,
        )],
        Shape::Value(Value::Count(most)) => vec![
            (
                format!("text where `{path}` is a count"),
                replaced("many"),
                at,
            ),
            (
                format!("a count past the most `{path}` holds"),
                replaced(&(u128::from(most) + 1).to_string()),
                at,
            ),
        ],
        Shape::Value(Value::Boolean) => vec![(
            format!("text where `{path}` is true or false"),
            replaced("perhaps"),
            at,
        )],
        _ => Vec::new(),
    }
}
