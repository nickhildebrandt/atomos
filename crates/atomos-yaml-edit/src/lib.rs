// SPDX-License-Identifier: Apache-2.0

//! Editing a configuration file a person also edits: the bytes a change
//! does not touch stay as they were, and every change is proved by reading
//! the result again ([decision 0101](../../../docs/decisions/0101-the-configuration-editor.md)).
//!
//! A file is [`read`] with the grammar every configuration is read with,
//! `atomos-yaml`'s, into a [`Document`]: the file's text and its layout --
//! each node's place, its style, the indentation around it -- taken from the
//! reader's own events and their byte ranges, so that the editor and
//! `validate` cannot disagree about what the file says. An
//! [`Operation`] is turned into one replacement of a range of the text,
//! written in the file's own indentation and sequence style. The result is
//! then read again by the same reader and its meaning compared with the
//! meaning before plus the intended change: any other difference refuses the
//! operation, and the document stays as it was.
//!
//! The operations are the seven of the explicit-choices design (§2.5): set a
//! scalar ([`Operation::Set`]); insert an entry at its canonical position and
//! insert a block ([`Operation::Insert`], whose value is a single value or a
//! whole block); remove an entry with the comments above it, and remove an
//! item of a list ([`Operation::Remove`]); append to a list, block or flow
//! ([`Operation::Append`]); rename a key ([`Operation::Rename`]); and write a
//! one-line comment ([`Operation::Comment`]).
//!
//! What is written is written whole: [`replaced`] puts every file a change
//! touches in place together -- each written beside itself and synced
//! first, then renamed over it -- or none of them, against any error; and
//! of two commands that write one file at once, one is made whole and the
//! other refused whole, never both said done. A
//! crash between two files leaves a journal of the write, which the next
//! atomos command that reads a configuration of the directory, or writes
//! there, finishes ([`recovered`]); a file a person changed in between
//! refuses it, named, and is left to them. A project's directory comes from
//! a repository, so everything the editor writes there is tagged under a
//! key of the running user's own ([`Keyring`]), and what its tag does not
//! hold under is foreign: never honoured, never taken away, and said.
//!
//! An entry added to a file, its comment and every other byte kept:
//!
//! ```
//! use atomos_yaml_edit::{Operation, Path, Placement, Value};
//!
//! let mut document = atomos_yaml_edit::read("# The office's server.\nname: office\n")?;
//! document.apply(&Operation::Insert {
//!     path: Path::root(),
//!     key: "timezone".to_owned(),
//!     value: Value::plain("UTC"),
//!     placement: Placement::Last,
//! })?;
//! assert_eq!(
//!     document.text(),
//!     "# The office's server.\nname: office\ntimezone: UTC\n"
//! );
//! # Ok::<(), atomos_yaml_edit::Error>(())
//! ```

#![forbid(unsafe_code)]

mod journal;
mod key;
mod layout;
mod meaning;
mod operations;
mod preservation;
mod render;
mod replace;

use std::fmt;
use std::ops::Range;

use self::layout::{Layout, Style};
use self::meaning::Meaning;
use self::operations::Planned;

pub use self::journal::{Journal, Malformed, Recovered, recovered};
pub use self::key::{JournalKey, Keyring, Refusal};
pub use self::replace::{Holder, Replacement, TELLING, Waiting, replaced, replaced_saying};

/// One step of a [`Path`]: an entry of a mapping, or an item of a list.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Segment {
    /// The entry of a mapping whose key is this.
    Key(String),
    /// The item of a list at this position, the first 0.
    Index(usize),
    /// The item of a list that is a mapping whose entry `field` is `value`:
    /// how atomos names the items of its lists (`name: gw01`, `network: lan`).
    Item {
        /// The key that names an item.
        field: String,
        /// The name.
        value: String,
    },
}

/// Where a node is in a document: the steps from its root.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Path {
    /// The steps, the first from the root.
    pub segments: Vec<Segment>,
}

impl Path {
    /// The root.
    #[must_use]
    pub fn root() -> Self {
        Self::default()
    }

    /// This path, then the entry `key`.
    #[must_use]
    pub fn key(mut self, key: &str) -> Self {
        self.segments.push(Segment::Key(key.to_owned()));
        self
    }

    /// This path, then the item at `index`.
    #[must_use]
    pub fn index(mut self, index: usize) -> Self {
        self.segments.push(Segment::Index(index));
        self
    }

    /// This path, then the item whose entry `field` is `value`.
    #[must_use]
    pub fn item(mut self, field: &str, value: &str) -> Self {
        self.segments.push(Segment::Item {
            field: field.to_owned(),
            value: value.to_owned(),
        });
        self
    }
}

impl fmt::Display for Path {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.segments.is_empty() {
            return f.write_str("the document's root");
        }
        for (number, segment) in self.segments.iter().enumerate() {
            match segment {
                Segment::Key(key) if number == 0 => write!(f, "{key}")?,
                Segment::Key(key) => write!(f, ".{key}")?,
                Segment::Index(index) => write!(f, "[{index}]")?,
                Segment::Item { field, value } => write!(f, "[{field}={value}]")?,
            }
        }
        Ok(())
    }
}

/// A single value, as it is to read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scalar {
    /// Text: read as this string, whatever it looks like. The editor writes
    /// it plain where that reads as the same text, and quoted, or as a
    /// literal block where it has several lines, where it would not; each
    /// `${` in it is written `$${`, so that the configuration reads these
    /// characters and no reference (decision 0282, T2).
    Text(String),
    /// A plain scalar written as it is: what the schema reads as other than
    /// text -- a number, `true`, a day -- or text the caller wants unquoted,
    /// a reference `${name}` among it. Refused where it would not read back
    /// as this plain scalar.
    Plain(String),
}

/// A value an operation writes: a single value or a whole block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// A single value.
    Scalar(Scalar),
    /// A mapping, its entries in the order given.
    Mapping(Vec<(String, Value)>),
    /// A list.
    Sequence(Vec<Value>),
}

impl Value {
    /// Text, read as this string ([`Scalar::Text`]).
    #[must_use]
    pub fn text(text: &str) -> Self {
        Self::Scalar(Scalar::Text(text.to_owned()))
    }

    /// A plain scalar written as it is ([`Scalar::Plain`]).
    #[must_use]
    pub fn plain(text: &str) -> Self {
        Self::Scalar(Scalar::Plain(text.to_owned()))
    }

    /// A mapping of these entries, in this order.
    #[must_use]
    pub fn mapping(entries: Vec<(&str, Self)>) -> Self {
        Self::Mapping(
            entries
                .into_iter()
                .map(|(key, value)| (key.to_owned(), value))
                .collect(),
        )
    }
}

/// Where an inserted entry lands among a mapping's entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Placement {
    /// After every entry.
    Last,
    /// At its canonical position: the keys in their canonical order -- the
    /// reference's, which the schema registry will give -- and the entry
    /// after the last entry written whose key comes before its own, or
    /// before the first whose key comes after it; last where the order
    /// names none of them.
    Ordered(Vec<String>),
}

/// Whether a value that holds a reference, `${name}`, may be set to another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Substitution {
    /// Refused: a value a variable fills is not replaced silently (the
    /// explicit-choices design §2.5). The caller asks the person, and sets
    /// it with [`Substitution::Replaced`] where they agree.
    Kept,
    /// Replaced: the person agreed to write a value in its place.
    Replaced,
}

/// A change to a document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Operation {
    /// The single value at `path` set to `value`. A comment on its line stays
    /// on its line.
    Set {
        /// The value's place.
        path: Path,
        /// What it is to be.
        value: Scalar,
        /// Whether a value there that holds a reference may be replaced.
        substitution: Substitution,
    },
    /// The entry `key: value` inserted into the mapping at `path` -- a
    /// mapping, a null, or an empty document -- at `placement`. A value
    /// that is a block is written as one, in the file's indentation.
    Insert {
        /// The mapping's place.
        path: Path,
        /// The new entry's key.
        key: String,
        /// Its value.
        value: Value,
        /// Where it lands.
        placement: Placement,
    },
    /// The entry or item at `path` removed, with the comments directly above
    /// it; a collection left empty is written `{}` or `[]`.
    Remove {
        /// The entry's or item's place.
        path: Path,
    },
    /// `value` appended to the list at `path` -- a list or a null.
    Append {
        /// The list's place.
        path: Path,
        /// The new item.
        value: Value,
    },
    /// The key of the entry at `path` renamed to `key`.
    Rename {
        /// The entry's place.
        path: Path,
        /// Its new key.
        key: String,
    },
    /// A comment of one line, `# text`, above the entry or item at `path` of
    /// a block collection -- never over a person's: refused where one is
    /// there already.
    Comment {
        /// The entry's or item's place.
        path: Path,
        /// The comment's text, after `# `.
        text: String,
    },
}

impl Operation {
    /// The place the operation names.
    #[must_use]
    pub fn path(&self) -> &Path {
        match self {
            Self::Set { path, .. }
            | Self::Insert { path, .. }
            | Self::Remove { path }
            | Self::Append { path, .. }
            | Self::Rename { path, .. }
            | Self::Comment { path, .. } => path,
        }
    }

    /// The operation's word, as an error names it.
    #[must_use]
    pub fn word(&self) -> &'static str {
        match self {
            Self::Set { .. } => "set",
            Self::Insert { .. } => "insert",
            Self::Remove { .. } => "remove",
            Self::Append { .. } => "append",
            Self::Rename { .. } => "rename",
            Self::Comment { .. } => "comment",
        }
    }
}

/// What an operation changed of a document's text: the bytes `range` of the
/// text before were replaced by `written` bytes. Every byte outside the
/// range is the same before and after.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Splice {
    /// The bytes replaced, in the text before.
    pub range: Range<usize>,
    /// How many bytes stand in their place.
    pub written: usize,
}

/// What a node is, as a caller asks of a document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A single value; a null among them.
    Scalar,
    /// A mapping.
    Mapping,
    /// A list.
    Sequence,
}

/// A configuration file as the editor holds it: its text, how it is laid
/// out, and what it means.
#[derive(Debug, Clone)]
pub struct Document {
    /// The text.
    text: String,
    /// Its layout, as the parser read it.
    layout: Layout,
    /// What it means.
    meaning: Meaning,
    /// The file's own indentation and sequence style.
    style: Style,
}

/// The text `text` read as a document to edit.
///
/// # Errors
///
/// [`Error::Syntax`] for text that is no YAML atomos reads, as
/// `atomos-yaml` refuses it -- several documents, anchors, aliases and tags
/// among it; and [`Error::Unsupported`] for a layout the editor cannot
/// place an edit in: a null key, a tab or a comma that begins a line of a
/// flow collection, a block scalar of nothing but white space.
pub fn read(text: &str) -> Result<Document, Error> {
    let body = &text[mark(text)..];
    // atomos's YAML takes one byte order mark, as the first character
    // alone: a second is a character it refuses where it stands, never one
    // the reader of the body would take for its first.
    if body.starts_with('\u{feff}') {
        return Err(Error::Syntax {
            line: 1,
            column: 1,
            why: atomos_yaml::Kind::Character('\u{feff}').to_string(),
        });
    }
    let layout = layout::read(body)?;
    let meaning = meaning::of(&layout);
    let style = Style::of(body, &layout);
    Ok(Document {
        text: text.to_owned(),
        layout,
        meaning,
        style,
    })
}

/// How long the byte order mark that begins `text` is, where one does: the
/// editor reads, plans and places everything in the text after it, and
/// writes it back as it was.
fn mark(text: &str) -> usize {
    if text.starts_with('\u{feff}') {
        '\u{feff}'.len_utf8()
    } else {
        0
    }
}

impl Document {
    /// The text, with every operation applied.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The text, with every operation applied.
    #[must_use]
    pub fn into_text(self) -> String {
        self.text
    }

    /// What the node at `path` is, where there is one.
    #[must_use]
    pub fn kind(&self, path: &Path) -> Option<Kind> {
        let site = operations::locate(&self.layout, path).ok()?;
        Some(site.node.kind())
    }

    /// Whether there is a node at `path`.
    #[must_use]
    pub fn contains(&self, path: &Path) -> bool {
        self.kind(path).is_some()
    }

    /// Every node's path, the root's first, in the order the file writes
    /// them: an entry by its key, an item by its position; none for a
    /// document of nothing but comments.
    #[must_use]
    pub fn paths(&self) -> Vec<Path> {
        let mut paths = Vec::new();
        if let Some(root) = &self.layout.root {
            layout::paths(root, &mut Path::root(), &mut paths);
        }
        paths
    }

    /// `operation` applied: the text replaced in one range, read again, and
    /// held to the meaning before with the intended change. Answers what
    /// changed.
    ///
    /// # Errors
    ///
    /// Nothing at the operation's path, or something of another kind; a key
    /// there already; a value that holds a reference set without
    /// [`Substitution::Replaced`]; a comment where a person's is; a value
    /// that cannot be written there; or a result whose reading is not the
    /// intended change -- each with the document as it was.
    pub fn apply(&mut self, operation: &Operation) -> Result<Splice, Error> {
        let planned = operations::plan(self, operation)?;
        self.spliced(operation, &planned)
    }

    /// The entry `key: value` of the mapping at `at`, in place of the one
    /// there -- taken out whole, with the comments directly above it -- and
    /// landing at `placement`: both steps, or neither.
    ///
    /// # Errors
    ///
    /// As [`Self::apply`] of the removal or the insertion, with the
    /// document as it was.
    pub fn put(
        &mut self,
        at: &Path,
        (key, value): (&str, Value),
        placement: Placement,
    ) -> Result<(), Error> {
        let before = self.clone();
        let there = at.clone().key(key);
        let put = if self.contains(&there) {
            self.apply(&Operation::Remove { path: there }).map(drop)
        } else {
            Ok(())
        }
        .and_then(|()| {
            self.apply(&Operation::Insert {
                path: at.clone(),
                key: key.to_owned(),
                value,
                placement,
            })
            .map(drop)
        });
        if put.is_err() {
            *self = before;
        }
        put
    }

    /// `value` at the end of the list `key` of the mapping at `at` -- the
    /// list begun, landing at `placement`, where there is none.
    ///
    /// # Errors
    ///
    /// As [`Self::apply`] of the appending or the insertion.
    pub fn appended(
        &mut self,
        at: &Path,
        (key, value): (&str, Value),
        placement: Placement,
    ) -> Result<(), Error> {
        let list = at.clone().key(key);
        if self.contains(&list) {
            self.apply(&Operation::Append { path: list, value })?;
        } else {
            self.apply(&Operation::Insert {
                path: at.clone(),
                key: key.to_owned(),
                value: Value::Sequence(vec![value]),
                placement,
            })?;
        }
        Ok(())
    }

    /// The text after its byte order mark, where it has one: what the
    /// layout and every plan place their ranges in.
    fn body(&self) -> &str {
        &self.text[mark(&self.text)..]
    }

    /// `planned` spliced in for `operation`, and held to what it planned:
    /// the reading it is to have -- the editor's and the configuration's
    /// reader's alike -- the comment it is to write, and every comment not
    /// its own kept where it stands.
    fn spliced(&mut self, operation: &Operation, planned: &Planned) -> Result<Splice, Error> {
        let mark = mark(&self.text);
        let body = self.body();
        let mut text = String::with_capacity(self.text.len() + planned.text.len());
        text.push_str(&self.text[..mark + planned.range.start]);
        text.push_str(&planned.text);
        text.push_str(&body[planned.range.end..]);
        let unverified = || Error::Unverified {
            path: operation.path().to_string(),
            operation: operation.word(),
        };
        let new_body = &text[mark..];
        // What atomos's YAML reads no text past -- nested too deep, too many
        // values, too long -- is no edit to write, and no mistake of the
        // plan's either.
        let (depth, values) = planned.meaning.extent();
        let past = if depth > atomos_yaml::MOST_DEPTH {
            Some("lists and tables would be nested deeper than atomos's YAML reads them")
        } else if values > atomos_yaml::MOST_VALUES {
            Some("the file would hold more values than atomos's YAML reads in one")
        } else if text.len() > atomos_yaml::MOST_BYTES {
            Some("the file would be longer than atomos's YAML reads")
        } else {
            None
        };
        if let Some(why) = past {
            return Err(Error::Unwritable {
                path: operation.path().to_string(),
                why,
            });
        }
        // A block scalar before what was written takes in the lines after
        // it that are indented as deep as its text, and white space -- or
        // is no YAML with them, where they hold a tab: the edit cannot be
        // written so that they stay apart. Where the result, that white
        // space taken away, reads -- as intended, where it read at all --
        // it is what refused the edit.
        let written_end = planned.range.start + planned.text.len();
        let taken_in = || Error::Unwritable {
            path: operation.path().to_string(),
            why: "a block text before what is written would take in the lines after it",
        };
        let blanked = || layout::read(&layout::blanked(new_body, written_end));
        let layout = layout::read(new_body).map_err(|_| {
            if blanked().is_ok() {
                taken_in()
            } else {
                unverified()
            }
        })?;
        if layout.reached_over(written_end) {
            return Err(taken_in());
        }
        let meaning = meaning::of(&layout);
        let comment_there = planned
            .comment
            .is_none_or(|at| layout.comments.binary_search(&at).is_ok());
        let comments_kept = preservation::kept(
            preservation::Side {
                text: body,
                comments: &self.layout.comments,
            },
            preservation::Side {
                text: new_body,
                comments: &layout.comments,
            },
            &preservation::Bounds {
                range: planned.range.clone(),
                written: planned.text.len(),
                owned: &planned.owned,
                subject: planned.subject.as_ref(),
                comment: planned.comment,
            },
        );
        if meaning != planned.meaning {
            let intended = blanked().is_ok_and(|read| meaning::of(&read) == planned.meaning);
            return Err(if intended { taken_in() } else { unverified() });
        }
        if !comment_there || !comments_kept {
            return Err(unverified());
        }
        let splice = Splice {
            range: mark + planned.range.start..mark + planned.range.end,
            written: planned.text.len(),
        };
        self.style = Style::of(new_body, &layout);
        self.text = text;
        self.layout = layout;
        self.meaning = meaning;
        Ok(splice)
    }
}

/// Why a document could not be read or edited, or files not written.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The text is no YAML atomos reads: what `atomos-yaml` refused, where.
    #[error("line {line}, column {column}: {why}")]
    Syntax {
        /// Where the reader stopped, one-based.
        line: usize,
        /// Its column, one-based.
        column: usize,
        /// What the reader said.
        why: String,
    },
    /// YAML the editor does not edit.
    #[error("line {line}: {what}, which the editor does not edit")]
    Unsupported {
        /// Where, one-based.
        line: usize,
        /// What: "a key that is a null", "a block scalar of nothing but white
        /// space".
        what: &'static str,
    },
    /// Nothing at the path.
    #[error("{path}: nothing is there")]
    Missing {
        /// The path.
        path: String,
    },
    /// Something at the path, of another kind than the operation needs.
    #[error("{path}: expected {expected} there")]
    Mismatched {
        /// The path.
        path: String,
        /// What the operation needs: "a mapping".
        expected: &'static str,
    },
    /// The key is there already.
    #[error("{path}: the key `{key}` is there already")]
    Exists {
        /// The mapping's path.
        path: String,
        /// The key.
        key: String,
    },
    /// The value there holds a reference, and was not to be replaced.
    #[error(
        "{path}: its value is filled by `{expression}`, and is replaced only where a person \
         agrees"
    )]
    Substituted {
        /// The value's path.
        path: String,
        /// The reference, `${name}`.
        expression: String,
    },
    /// A comment is above the entry already: a person's, never written over.
    #[error("{path}: a comment is above it already, and a person's is never written over")]
    Commented {
        /// The entry's path.
        path: String,
    },
    /// The operation cannot be written there.
    #[error("{path}: {why}")]
    Unwritable {
        /// The path.
        path: String,
        /// Why not.
        why: &'static str,
    },
    /// The result, read again, is not the intended change: nothing changed.
    #[error(
        "{path}: the file, read again after the {operation}, says something else than \
         intended, and was left as it was"
    )]
    Unverified {
        /// The path.
        path: String,
        /// The operation's word.
        operation: &'static str,
    },
    /// A file is not what it was when it was read: nothing was written.
    #[error(
        "{path} changed since it was read -- another command wrote it meanwhile, or a person -- \
         and nothing was written: run the command again"
    )]
    Changed {
        /// The file.
        path: String,
    },
    /// A file could not be written beside its place: nothing was changed.
    #[error("{path} could not be written, and nothing was changed")]
    Unwritten {
        /// The file.
        path: String,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A file could not be put in place, and every file put in place before
    /// it was put back as it was.
    #[error("{path} could not be put in place, and every file says again what it said")]
    Restored {
        /// The file.
        path: String,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A file could not be put in place, and not every file put in place
    /// before it could be put back.
    #[error(
        "{path} could not be put in place, and what was put in place before could not all be \
         put back -- {why}"
    )]
    Unrestored {
        /// The file.
        path: String,
        /// Each file that was not put back, and why.
        why: String,
        /// Why the file could not be put in place.
        #[source]
        source: std::io::Error,
    },
    /// A private file belongs to another user: nothing was written.
    #[error(
        "{path} belongs to user {uid}, and what atomos writes there is for its writer alone: \
         written in that user's name it would be theirs to read -- run atomos as that user, or \
         give the file to the one who runs it, and nothing was changed"
    )]
    Foreign {
        /// The file.
        path: String,
        /// Its owner.
        uid: u32,
    },
    /// A file is a symbolic link: nothing was written.
    #[error(
        "{path} is a symbolic link: atomos replaces the file itself and never writes through a \
         link -- put the file in the link's place, and nothing was changed"
    )]
    Linked {
        /// The link.
        path: String,
    },
    /// Every file was put in place, and a directory could not be synced.
    #[error(
        "every file was put in place, but {path} could not be synced: a power loss now could \
         still undo the change"
    )]
    Undurable {
        /// The directory.
        path: String,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A journal of a write cut short does not read.
    #[error(
        "{path}, line {line}: {why} -- it is to record a write of several files cut short: put \
         back every file of its directory as the repository has it, then remove it"
    )]
    Journal {
        /// The journal.
        path: String,
        /// Its line, one-based.
        line: usize,
        /// What is wrong with it.
        why: journal::Malformed,
    },
    /// A write cut short cannot be finished: a file of it is not as it left
    /// it. Nothing was changed.
    #[error(
        "{journal} records a write of several files that was cut short, and it cannot be \
         finished: {path} {why} -- put back every file it names as the repository has it, then \
         remove {journal}"
    )]
    Interrupted {
        /// The journal.
        journal: String,
        /// The file.
        path: String,
        /// What is wrong with it.
        why: &'static str,
    },
    /// The key journals are tagged under, or its directory, is refused.
    #[error(
        "{path}: {why} -- it is the key atomos tags what it writes beside a file with, and is to \
         be a file of 32 bytes at mode 0600 in a directory at 0700, both the running user's own, \
         as atomos makes it: put that right, or remove it and the next write makes a new one"
    )]
    Key {
        /// The key's file, or its directory.
        path: String,
        /// Why it is refused.
        why: key::Refusal,
    },
    /// The key journals are tagged under could not be read or made.
    #[error(
        "{path}: the key atomos tags what it writes beside a file with could not be read or made"
    )]
    Unkeyed {
        /// The key's file, or its directory.
        path: String,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The machine's cryptography made no tag: no randomness for a
    /// write's nonce, or no MAC.
    #[error("atomos could not tag what it writes beside a file")]
    Untaggable(#[source] atomos_cryptography::Refused),
    /// The key its journals are tagged under was not made: no randomness.
    #[error("atomos could not make the key it tags what it writes beside a file with")]
    Unmade(#[from] atomos_cryptography::random::Unmade),
    /// Nothing says where the running user's state is, which holds the key
    /// journals are tagged under.
    #[error(
        "atomos keeps the key it tags what it writes beside a file with in the user's state \
         directory, and knows none"
    )]
    Stateless(#[source] atomos_directories::Error),
    /// A write cut short could not be finished, or a file a crash left
    /// could not be taken away.
    #[error(
        "{path}: what a write cut short left could not be finished or taken away -- run the \
         command again"
    )]
    Unrecovered {
        /// The file or directory.
        path: String,
        /// Why.
        #[source]
        source: std::io::Error,
    },
}

impl From<atomos_cryptography::mac::Refused> for Error {
    /// No tag was made: said as the MAC said it.
    fn from(refused: atomos_cryptography::mac::Refused) -> Self {
        Self::Untaggable(refused.why)
    }
}

impl From<atomos_cryptography::random::Unavailable> for Error {
    /// No nonce was drawn for a write's name: said as the generator said
    /// it.
    fn from(unavailable: atomos_cryptography::random::Unavailable) -> Self {
        Self::Untaggable(unavailable.why)
    }
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::policy::keys::KeyKind;
    use atomos_cryptography::{mac, random};

    use super::operations::Planned;
    use super::{Error, Operation, Path, Placement, Value, read};

    /// Verifies: REQ-CONFIG-735. Technique: error guessing -- the
    /// cryptography refusing what a tag needs: its MAC key, asked of a kind
    /// the register derives none for, and the generator, unavailable for a
    /// write's nonce. Oracle: the error's own words, the cause said under
    /// them, never a tag taken for made.
    #[test]
    fn a_tag_the_cryptography_refuses_is_said_untaggable_with_its_cause() {
        let key = atomos_secret::SecretBox::new(Box::new([7; atomos_secret::KEY]));
        let refused = || {
            mac::Key::derived(KeyKind::Pool, &key, b"atomos edit tag")
                .expect_err("a pool's key is no MAC's")
        };
        for error in [
            Error::from(refused()),
            Error::from(random::Unavailable { why: refused().why }),
        ] {
            let said = atomos_error::said(&error);
            assert!(matches!(error, Error::Untaggable(_)), "{said}");
            assert!(
                said.starts_with("atomos could not tag what it writes beside a file")
                    && said.contains("a key derived for a MAC of a kind"),
                "{said}"
            );
        }
    }

    /// Verifies: decision 0101. Technique: state transition. Oracle: specification.
    /// State transitions of an entry put: absent, it is inserted at its
    /// canonical place; present, it is replaced whole there, the comment
    /// above it with it; refused, the document is left as it was. Oracle:
    /// the operations' own specification ([`Operation::Remove`],
    /// [`Operation::Insert`]) and their layout rule, that a block the root
    /// gains stands apart by blank lines.
    #[test]
    fn an_entry_put_lands_at_its_place_and_replaces_the_one_there_whole() {
        let order = || Placement::Ordered(vec!["a".to_owned(), "b".to_owned(), "c".to_owned()]);
        let mut document = read("a: 1\nc: 3\n").expect("read");
        document
            .put(&Path::root(), ("b", Value::plain("2")), order())
            .expect("inserted");
        assert_eq!(document.text(), "a: 1\nb: 2\nc: 3\n");
        let mut document = read("a: 1\n# old\nb:\n  x: 1\nc: 3\n").expect("read");
        document
            .put(
                &Path::root(),
                ("b", Value::mapping(vec![("y", Value::plain("2"))])),
                order(),
            )
            .expect("replaced");
        assert_eq!(document.text(), "a: 1\n\nb:\n  y: 2\n\nc: 3\n");
        let mut document = read("a: [1]\n").expect("read");
        assert!(
            document
                .put(&Path::root().key("a"), ("b", Value::plain("2")), order())
                .is_err()
        );
        assert_eq!(document.text(), "a: [1]\n");
        // Refused after the entry there was taken out: put back whole. A
        // plain scalar that would read as another value is refused at its
        // insertion.
        let mut document = read("a: 1\nb: 2\n").expect("read");
        assert!(
            document
                .put(&Path::root(), ("b", Value::plain("x: y")), order())
                .is_err()
        );
        assert_eq!(document.text(), "a: 1\nb: 2\n");
    }

    /// Verifies: decision 0101. Technique: state transition. Oracle: specification.
    /// State transitions of an item appended: with no list, one is begun
    /// at its place holding the item; with one, the item goes at its end;
    /// a key that holds no list refuses it. Oracle: [`Operation::Insert`]
    /// and [`Operation::Append`], and the layout rule above.
    #[test]
    fn an_item_appended_begins_its_list_or_ends_the_one_there() {
        let mut document = read("a: 1\n").expect("read");
        document
            .appended(&Path::root(), ("l", Value::plain("x")), Placement::Last)
            .expect("begun");
        assert_eq!(document.text(), "a: 1\n\nl:\n  - x\n");
        document
            .appended(&Path::root(), ("l", Value::plain("y")), Placement::Last)
            .expect("appended");
        assert_eq!(document.text(), "a: 1\n\nl:\n  - x\n  - y\n");
        let mut document = read("l: 1\n").expect("read");
        assert!(
            document
                .appended(&Path::root(), ("l", Value::plain("y")), Placement::Last)
                .is_err()
        );
    }

    #[test]
    fn a_plan_whose_result_is_not_what_it_planned_is_refused_unchanged() {
        let mut document = read("a: 1\n").expect("read");
        let operation = Operation::Remove {
            path: Path::root().key("a"),
        };
        let meaning = document.meaning.clone();
        let plans = [
            // A text that no longer reads.
            Planned {
                range: 3..4,
                text: "[".to_owned(),
                meaning: meaning.clone(),
                comment: None,
                owned: 0..0,
                subject: None,
            },
            // One that reads otherwise than planned.
            Planned {
                range: 0..5,
                text: String::new(),
                meaning: meaning.clone(),
                comment: None,
                owned: 0..0,
                subject: None,
            },
            // One without the comment it was to write.
            Planned {
                range: 0..0,
                text: String::new(),
                meaning: meaning.clone(),
                comment: Some(0),
                owned: 0..0,
                subject: None,
            },
        ];
        for planned in plans {
            let error = document
                .spliced(&operation, &planned)
                .expect_err("not what was planned");
            assert!(
                matches!(&error, Error::Unverified { path, operation: "remove" } if path == "a"),
                "{}",
                atomos_error::said(&error)
            );
            assert_eq!(document.text(), "a: 1\n");
        }
    }
}
