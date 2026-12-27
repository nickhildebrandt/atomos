// SPDX-License-Identifier: Apache-2.0

//! A configuration file in its one canonical form (decision 0282, rule
//! S-FORM-1, roadmap M3.183): every block's keys in the schema's order, a
//! list of single words or names in flow style, entries in block style, a
//! value quoted only where it would not read back plain as the same text
//! (Q-525), two columns of indentation, and every comment where a person
//! wrote it -- as `terraform fmt`, `gofmt` and `cue fmt` write theirs, so
//! that every file reads alike.
//!
//! The form is the configuration editor's ([`atomos_yaml_edit`]): the file is
//! read with the reader every configuration is read with, written anew by
//! the editor's own writer of a value, and proved by reading it again to
//! mean what it meant and to keep each comment at its place
//! ([`atomos_yaml_edit::Document::canonical`]). The order is the schema
//! registry's ([`crate::schema::registry`]): the order each block's type
//! declares its fields in. A key the schema does not have keeps its place
//! after those it has, for `validate` to name.

use atomos_yaml_edit::{self as edit, Document};

use crate::schema::registry::{self, File};

/// `text`, a `file` of a project, in its canonical form.
///
/// # Errors
///
/// [`edit::Error`]: text that is no YAML atomos reads or the editor edits,
/// at its line, or a form that does not read as the file did -- each with
/// nothing written.
pub fn written(file: File, text: &str) -> Result<Document, edit::Error> {
    let schema = registry::registry();
    edit::read(text)?.canonical(&|path: &edit::Path| schema.keys(file, &path.segments))
}

/// Where `value`, to be written at `at` in a `file` of a project, goes
/// among the keys of the mapping at `at`'s parent, and `value` with every
/// mapping in it in the schema's order: what an edit writes anew, in the
/// canonical form already -- `atomos init`, `atomos admin` and the
/// assistant's writes alike.
#[must_use]
pub fn placed(file: File, at: &edit::Path, value: edit::Value) -> (edit::Placement, edit::Value) {
    let schema = registry::registry();
    let order = |path: &edit::Path| schema.keys(file, &path.segments);
    let mut parent = at.clone();
    parent.segments.pop();
    (
        edit::Placement::Ordered(order(&parent)),
        value.arranged(at, &order),
    )
}

/// `value` at the end of the list `key` of the mapping at `at` in
/// `document`, a `file` of a project -- the list begun where there is
/// none -- placed and arranged as the canonical form writes it
/// ([`placed`]): the one way a writer appends, so that none names a place
/// of its own (decision 0282, S-FORM-1).
///
/// # Errors
///
/// As [`Document::appended`].
pub fn appended(
    document: &mut Document,
    file: File,
    at: &edit::Path,
    (key, value): (&str, edit::Value),
) -> Result<(), edit::Error> {
    let (placement, list) = placed(
        file,
        &at.clone().key(key),
        edit::Value::Sequence(vec![value]),
    );
    match list {
        edit::Value::Sequence(items) => items
            .into_iter()
            .try_for_each(|item| document.appended(at, (key, item), placement.clone())),
        list => document.put(at, (key, list), placement),
    }
}

/// The entry `key: value` of the mapping at `at` in `document`, a `file`
/// of a project, in place of the one there, placed and arranged as the
/// canonical form writes it ([`placed`]).
///
/// # Errors
///
/// As [`Document::put`].
pub fn put(
    document: &mut Document,
    file: File,
    at: &edit::Path,
    (key, value): (&str, edit::Value),
) -> Result<(), edit::Error> {
    let (placement, value) = placed(file, &at.clone().key(key), value);
    document.put(at, (key, value), placement)
}

/// Where two texts first differ: a line's number, counted from one, and
/// that line in each -- nothing where a text ends before the other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Difference {
    /// The line, counted from one.
    pub line: usize,
    /// The line as it is, where there is one.
    pub before: Option<String>,
    /// The line in the canonical form, where there is one.
    pub after: Option<String>,
}

/// The first line on which `before` and `after` differ, where they do.
#[must_use]
pub fn difference(before: &str, after: &str) -> Option<Difference> {
    if before == after {
        return None;
    }
    let mut old = before.split_inclusive('\n');
    let mut new = after.split_inclusive('\n');
    let mut line = 1;
    loop {
        match (old.next(), new.next()) {
            (Some(one), Some(other)) if one == other => line += 1,
            (one, other) => {
                let line_of = |text: &str| text.trim_end_matches('\n').to_owned();
                return Some(Difference {
                    line,
                    before: one.map(line_of),
                    after: other.map(line_of),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Difference, difference, written};
    use crate::schema::registry::File;

    /// Verifies: S-FORM-1. Technique: partition. Oracle: specification.
    #[test]
    fn the_first_difference_is_the_first_line_either_text_writes_otherwise() {
        assert_eq!(difference("a: 1\n", "a: 1\n"), None);
        assert_eq!(
            difference("a: 1\nb: 2\n", "a: 1\nb: 3\n"),
            Some(Difference {
                line: 2,
                before: Some("b: 2".to_owned()),
                after: Some("b: 3".to_owned()),
            })
        );
        assert_eq!(
            difference("a: 1\n", "a: 1\nb: 2\n"),
            Some(Difference {
                line: 2,
                before: None,
                after: Some("b: 2".to_owned()),
            })
        );
        // A last line without its break differs from one with it.
        assert_eq!(
            difference("a: 1", "a: 1\n"),
            Some(Difference {
                line: 1,
                before: Some("a: 1".to_owned()),
                after: Some("a: 1".to_owned()),
            })
        );
    }

    /// Verifies: S-FORM-1. Technique: partition. Oracle: specification
    /// (the schema's order of `ImageFile`'s and `Project`'s fields).
    #[test]
    fn each_file_s_keys_are_written_in_its_own_schema_s_order() {
        let project = written(File::Project, "machines: []\nname: office\n").expect("written");
        assert_eq!(project.text(), "name: office\nmachines: []\n");
        // A key the schema does not have keeps its place after those it has.
        let machine =
            written(File::Image, "unknown: 1\nsleep: never\nkeyboard: us\n").expect("written");
        assert_eq!(machine.text(), "keyboard: us\nsleep: never\nunknown: 1\n");
    }
}
