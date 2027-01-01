// SPDX-License-Identifier: Apache-2.0

//! Every object a save writes checked against the Arlington PDF Model
//! (the PDF Association's machine-readable definition of every object of
//! ISO 32000-2, Apache-2.0; its module `table`): a write that breaks it is refused
//! (REQ-PDF-228).
//!
//! # Typing
//!
//! An object is of the model's type the link that reaches it names. The
//! walk starts at the trailer, the model's `FileTrailer` -- its `/Root`
//! the catalogue, its `/Info` the document information -- and follows each
//! key's links, breadth first, reading each object as it is now (the
//! overlay first). Where a link offers several types, the object is of the
//! one Arlington's own checker, `TestGrammar`, chooses by its `/Type`,
//! `/Subtype` and the other keys it holds (its module `choice`). An object is
//! visited once with a type, and once before that without one where it is
//! first reached through a key the model does not define; so the walk
//! ends on cycles and is bounded by the objects it reaches. It ends as soon
//! as every written object has been visited with a type.
//!
//! Only what the save writes is judged; the rest is read for typing. A
//! written object the walk never reaches is refused: the writer writes no
//! object nothing refers to. The trailer's own objects are reached from
//! it, and a save writes no other object of the trailer's (a stream of
//! cross references is the update's own, never among what is judged); so
//! the rule has no exception. A written object reached only through keys
//! the model does not define (second-class names, a private dictionary's
//! contents) has no type, and is accepted unjudged. The model defines no
//! node of a name or number tree (its `MODEL_NOTES.md`): a node is
//! followed, its kids as nodes and its values as the tree's link names
//! them, and not judged.
//!
//! # Judging
//!
//! Each entry of a written dictionary or stream, and each element of a
//! written array, is judged by its row of the type: its value must be of
//! one of the row's types in the file's version (a reference counts as
//! what it refers to, a reference to no object as null); among the row's
//! possible values where they are a plain list; a reference where the row
//! asks an indirect one, and none where it asks a direct one; and the row
//! must be defined in the file's version, and not deprecated in it. A key
//! the type does not define is allowed, as PDF allows second-class names,
//! unless the type has a row for any key (the model's `*`), whose rules
//! it then keeps; an array element no row defines is refused. A required
//! key or element must be present, a page's inheritable ones in it or an
//! ancestor. A direct dictionary or array is judged the same way, nested
//! no deeper than the reader reads.
//!
//! The file's version is its own, or its catalogue's `/Version` as the
//! save leaves it where that names a later one (section 7.2.2).
//!
//! # What a save carries
//!
//! An entry whose value is the one the same key had in the object as last
//! saved -- an element likewise, at its index -- is carried, not written
//! anew, and is not judged; neither is anything nested in it. A required
//! key's absence is refused only of a new object, or where the object as
//! last saved had the key. A save is never refused for the original
//! document's own lapses, and never writes a new one.
//!
//! # A file written whole
//!
//! A file written whole is checked once read afresh (`check_whole`), by
//! the same walk, each object the writer made judged as new: every object
//! of a document of images; the catalogue, the page tree and what else
//! pages taken out or merged are put together with. The objects such a
//! file copies from another, as they are, are carried, as a save carries
//! them; a clean copy makes none of its own, and what the session changed
//! and did not save is judged before it is copied, as a save judges it.
//! Neither the object streams nor the stream of cross references, the
//! file's structure, which no link reaches, is judged.
//!
//! # What is not judged
//!
//! The column `SpecialCase`, which holds predicates over values -- ranges,
//! lengths, relations between keys; a list of possible values that holds
//! such a predicate, which then restricts nothing; the versions a link's
//! types are defined in (a link's type is chosen in every version); and a
//! condition of the columns Required and `IndirectReference` that cannot be
//! read exactly, which is unknown: required, direct or indirect only where
//! it is true by Kleene's logic. What is read exactly: `TRUE`, `FALSE`,
//! `fn:IsPresent(Key)`, `fn:Not`, `&&`, `||`, `@Key` compared with a
//! value (a key absent taken as its default), `fn:Contains(@Key,value)`,
//! `fn:SinceVersion`, `fn:BeforeVersion`, `fn:IsPDFVersion` and `fn:Eval`.
//! The forms read as unknown are listed in the head of
//! `data/arlington.rs`: those of other objects' keys (`parent::`,
//! `trailer::`, paths through keys), of a rectangle's size, of the fonts,
//! of name trees and of structure; and `fn:Extension`, as no file says
//! which extensions it uses. An extension's keys and values count as
//! defined from the version the extension names.

mod choice;
mod evaluate;
mod table;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt::{self, Write as _};
use std::sync::Arc;

use atomos_pdf_syntax::document::{Document, Version};
use atomos_pdf_syntax::object::ObjectIdentifier;

use crate::draft::Draft;
use crate::incremental::Entry;
use crate::object::{Dictionary, Indirect, Name, Object, Reference, read_indirect};
use table::{Basic, Expression, Indirection, Key, Kind, Row, Type};

atomos_error::error! {
    /// How a written object breaks the model.
    #[error(
        "object {object} breaks the Arlington PDF Model{place}: {rule}",
        place = place(key.as_deref(), definition.as_deref())
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Broken {
        /// The object's number.
        pub object: u32,
        /// Where in the object: its keys and its elements from the object
        /// down, as `/Resources/Font` or `/Kids[2]`; none for the object as
        /// a whole.
        pub key: Option<std::string::String>,
        /// The model's type the object is judged as, by the name of its file;
        /// none where the object is of none.
        pub definition: Option<&'static str>,
        /// The rule broken.
        pub rule: Rule,
    }
}

/// The rules of the model a written object can break.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// The value is of none of the types the model allows it, in the
    /// file's version.
    Mistyped,
    /// The value is none of those the model lists as possible.
    Impossible,
    /// A key or an element the model requires is absent.
    Missing,
    /// The key is defined from this version on, later than the file's.
    Introduced(Version),
    /// The key is deprecated from this version on, which the file is of or
    /// after.
    Deprecated(Version),
    /// The value is to be an indirect reference, and is direct.
    NotIndirect,
    /// The value is to be a direct object, and is a reference.
    NotDirect,
    /// The array holds an element its type defines no row for.
    Beyond,
    /// The value nests deeper than the reader reads.
    Nested,
    /// No reference from the trailer reaches the object.
    Unreached,
}

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mistyped => f.write_str("the value is of no type the model allows there"),
            Self::Impossible => {
                f.write_str("the value is none of those the model lists as possible")
            }
            Self::Missing => f.write_str("the model requires it, and it is absent"),
            Self::Introduced(version) => write!(
                f,
                "the model defines it from PDF {} on, later than the file's version",
                written(*version)
            ),
            Self::Deprecated(version) => write!(
                f,
                "the model deprecates it from PDF {} on",
                written(*version)
            ),
            Self::NotIndirect => {
                f.write_str("the model asks an indirect reference, and the value is direct")
            }
            Self::NotDirect => {
                f.write_str("the model asks a direct object, and the value is a reference")
            }
            Self::Beyond => f.write_str("the array's type defines no such element"),
            Self::Nested => f.write_str("the value nests deeper than a reader reads"),
            Self::Unreached => f.write_str("no reference from the trailer reaches the object"),
        }
    }
}

/// The version as PDF writes it, `1.7`.
fn written(version: Version) -> &'static str {
    match version {
        Version::Pdf10 => "1.0",
        Version::Pdf11 => "1.1",
        Version::Pdf12 => "1.2",
        Version::Pdf13 => "1.3",
        Version::Pdf14 => "1.4",
        Version::Pdf15 => "1.5",
        Version::Pdf16 => "1.6",
        Version::Pdf17 => "1.7",
        Version::Pdf20 => "2.0",
    }
}

/// Where a refusal is: at its key, of its type.
fn place(key: Option<&str>, definition: Option<&str>) -> std::string::String {
    let mut place = std::string::String::new();
    if let Some(key) = key {
        let _ = write!(place, " at {key}");
    }
    if let Some(definition) = definition {
        let _ = write!(place, " as {definition}");
    }
    place
}

/// That every object `entries` write keeps the model, as `draft` reaches
/// it from the trailer.
pub(crate) fn check(entries: &[Entry], draft: &Draft) -> Result<(), Broken> {
    let written = entries
        .iter()
        .filter_map(|entry| {
            let object = Arc::clone(entry.object.as_ref()?);
            Some((entry.reference.number, (entry.reference, object)))
        })
        .collect();
    Walk::new(Source::Draft(draft), written).run()
}

/// That the objects of `document` -- a file written whole, read afresh --
/// that the writer made keeps the model, each judged as new, as
/// `document` reaches it from its trailer: those `made` names, or every
/// one where it names none. The rest, another file's objects copied as
/// they are, is read for typing and not judged, as a save carries what it
/// does not write. The file's structure, its object streams and its
/// stream of cross references, is reached by no link and is no object
/// judged; an object the read cannot read is not either, as the fresh
/// read that proves the file refuses it.
pub(crate) fn check_whole(document: &Document, made: Option<&BTreeSet<u32>>) -> Result<(), Broken> {
    let written = document
        .cross_reference()
        .identifiers()
        .into_iter()
        .filter(|identifier| made.is_none_or(|made| made.contains(&identifier.number)))
        .filter_map(|identifier| {
            let reference = Reference {
                number: identifier.number,
                generation: u16::try_from(identifier.generation).ok()?,
            };
            let object = read_indirect(document.cross_reference(), reference).ok()?;
            let structure = object
                .dictionary()
                .and_then(|dictionary| dictionary.name(b"Type"))
                .is_some_and(|name| matches!(name.as_bytes(), b"XRef" | b"ObjStm"));
            (!structure).then(|| (reference.number, (reference, Arc::new(object))))
        })
        .collect();
    Walk::new(Source::Whole(document), written).run()
}

/// Where the walk reads objects from.
#[derive(Debug, Clone, Copy)]
enum Source<'a> {
    /// A draft being saved: each object as it is now, and as last saved.
    Draft(&'a Draft),
    /// A file written whole: every object new.
    Whole(&'a Document),
}

impl<'a> Source<'a> {
    /// The file as it was last saved, or the whole file.
    fn base(self) -> &'a Document {
        match self {
            Self::Draft(draft) => draft.base(),
            Self::Whole(document) => document,
        }
    }

    /// Object `reference` as it is now; none where it is deleted or cannot
    /// be read.
    fn object(self, reference: Reference) -> Option<Arc<Indirect>> {
        match self {
            Self::Draft(draft) => draft.object(reference),
            Self::Whole(document) => read_indirect(document.cross_reference(), reference)
                .ok()
                .map(Arc::new),
        }
    }

    /// Object `reference` as it was last saved; none in a file written
    /// whole, or where it was not there.
    fn earlier(self, reference: Reference) -> Option<Indirect> {
        match self {
            Self::Draft(draft) => read_indirect(draft.base().cross_reference(), reference).ok(),
            Self::Whole(_) => None,
        }
    }

    /// The trailer's `/Root` and `/Info`, as a dictionary.
    fn trailer(self) -> Dictionary {
        let (catalogue, information) = match self {
            Self::Draft(draft) => (draft.catalogue(), draft.information()),
            Self::Whole(document) => {
                let cross_reference = document.cross_reference();
                let reference = |identifier: ObjectIdentifier| {
                    u16::try_from(identifier.generation)
                        .ok()
                        .map(|generation| Reference {
                            number: identifier.number,
                            generation,
                        })
                };
                let information = cross_reference
                    .trailer()
                    .and_then(|trailer| trailer.reference(b"Info"))
                    .and_then(reference);
                let catalogue = reference(cross_reference.catalogue()).unwrap_or(Reference::new(0));
                (catalogue, information)
            }
        };
        let trailer = Dictionary::new().with("Root", catalogue);
        match information {
            Some(information) => trailer.with("Info", information),
            None => trailer,
        }
    }
}

/// The walk from the trailer: what it has reached and what it has yet to
/// read.
#[derive(Debug)]
struct Walk<'a> {
    /// Where the objects are read from.
    source: Source<'a>,
    /// The file's version.
    version: Version,
    /// How deep a value may nest: the reader's limit.
    nesting: usize,
    /// The objects the save writes, by number.
    written: BTreeMap<u32, (Reference, Arc<Indirect>)>,
    /// The objects reached, each with whether it was visited with a type.
    reached: HashMap<u32, bool>,
    /// The objects to visit, each with its type where it has one.
    queue: VecDeque<(Reference, Option<Typing>)>,
    /// How many written objects are yet to be visited with a type.
    untyped: usize,
    /// The keys and elements from the object being visited down to the
    /// value being judged.
    path: Vec<Segment>,
}

/// What an object is taken as.
#[derive(Debug, Clone, Copy)]
enum Typing {
    /// A type of the model.
    Model(&'static Type),
    /// A node of a name or number tree whose values are of these types.
    Tree(&'static [&'static str]),
}

/// A step of a path into an object.
#[derive(Debug, Clone)]
enum Segment {
    /// A dictionary's key.
    Key(Name),
    /// An array's element.
    Index(usize),
}

/// A dictionary or an array whose keys or elements a condition reads.
#[derive(Debug, Clone, Copy)]
enum Holder<'h> {
    /// A dictionary, or a stream's.
    Dictionary(&'h Dictionary),
    /// An array.
    Array(&'h [Object]),
}

impl<'h> Holder<'h> {
    /// The value at `key`, a key or an element's index; none where it is
    /// absent or null.
    fn get(self, key: &str) -> Option<&'h Object> {
        match self {
            Self::Dictionary(dictionary) => dictionary.get(key.as_bytes()),
            Self::Array(items) => key.parse::<usize>().ok().and_then(|index| items.get(index)),
        }
        .filter(|value| **value != Object::Null)
    }

    /// The value a row of `key` reads, as `TestGrammar` looks it up: a
    /// dictionary's at a name, an array's at an index, none at a wildcard.
    fn at(self, key: Key) -> Option<&'h Object> {
        match (self, key) {
            (Self::Dictionary(dictionary), Key::Name(name)) => dictionary.get(name.as_bytes()),
            (Self::Array(items), Key::Index(index) | Key::Repeat(index)) => items.get(index),
            _ => None,
        }
    }
}

/// A value as far as it is read: itself, or what a reference refers to.
#[derive(Debug, Clone, Copy)]
enum View<'v> {
    /// A direct object, or the object a reference refers to.
    Direct(&'v Object),
    /// The dictionary of the stream a reference refers to.
    Stream(&'v Dictionary),
    /// A reference to no object: null (section 7.3.10).
    Missing,
    /// A reference not read, as nothing asks what it refers to.
    Unresolved,
}

/// The null object, as a reference to no object is read.
static NULL: Object = Object::Null;

/// What is of no type of the model -- a node of a tree, whose values the
/// tree's link types -- as a type of no row: every key of it is followed
/// without a type.
static NO_TYPE: Type = Type {
    name: "no type of the model",
    rows: &[],
};

impl<'v> View<'v> {
    /// `value` as far as it is read, `held` what it refers to where it is
    /// a reference that was read (`read`).
    fn of(value: &'v Object, held: Option<&'v Indirect>, read: bool) -> Self {
        match (value, held) {
            (Object::Reference(_), Some(Indirect::Stream(stream))) => {
                Self::Stream(stream.dictionary())
            }
            (Object::Reference(_), Some(Indirect::Object(object))) => Self::Direct(object),
            (Object::Reference(_), None) if read => Self::Missing,
            (Object::Reference(_), None) => Self::Unresolved,
            (direct, _) => Self::Direct(direct),
        }
    }

    /// The object read, where it is no stream.
    fn object(self) -> Option<&'v Object> {
        match self {
            Self::Direct(object) => Some(object),
            Self::Missing => Some(&NULL),
            Self::Stream(_) | Self::Unresolved => None,
        }
    }

    /// The dictionary or array read, where it is one.
    fn holder(self) -> Option<Holder<'v>> {
        match self {
            Self::Direct(Object::Dictionary(dictionary)) | Self::Stream(dictionary) => {
                Some(Holder::Dictionary(dictionary))
            }
            Self::Direct(Object::Array(items)) => Some(Holder::Array(items)),
            _ => None,
        }
    }
}

/// What the visit of a dictionary or an array knows of it.
#[derive(Debug, Clone, Copy)]
struct Frame {
    /// Its type.
    definition: &'static Type,
    /// The number of the written object it is judged as part of; none
    /// where it is not judged.
    judged: Option<u32>,
    /// How deep it is nested in its object.
    depth: usize,
}

impl<'a> Walk<'a> {
    /// The walk of `source` that judges the objects `written`.
    fn new(source: Source<'a>, written: BTreeMap<u32, (Reference, Arc<Indirect>)>) -> Self {
        let declared = source.base().version();
        let catalogue = source
            .object(
                source
                    .trailer()
                    .reference(b"Root")
                    .unwrap_or(Reference::new(0)),
            )
            .and_then(|catalogue| {
                catalogue
                    .dictionary()
                    .and_then(|dictionary| dictionary.name(b"Version"))
                    .and_then(|name| Version::read(name.as_bytes()).ok())
            });
        Self {
            source,
            version: catalogue.map_or(declared, |catalogue| catalogue.max(declared)),
            nesting: source.base().context().limits().nesting(),
            untyped: written.len(),
            written,
            reached: HashMap::new(),
            queue: VecDeque::new(),
            path: Vec::new(),
        }
    }

    /// The walk from the trailer, until every written object has been
    /// visited with a type or nothing is left to visit; then the written
    /// objects never reached refused.
    fn run(mut self) -> Result<(), Broken> {
        let trailer = self.source.trailer();
        let definition = table::find("FileTrailer").unwrap_or(&NO_TYPE);
        self.dictionary(
            &trailer,
            None,
            false,
            Frame {
                definition,
                judged: None,
                depth: 0,
            },
        )?;
        while self.untyped > 0
            && let Some((reference, typing)) = self.queue.pop_front()
        {
            self.object(reference, typing)?;
        }
        match self
            .written
            .keys()
            .find(|number| !self.reached.contains_key(number))
        {
            Some(number) => Err(Broken {
                object: *number,
                key: None,
                definition: None,
                rule: Rule::Unreached,
            }),
            None => Ok(()),
        }
    }

    /// The visit of object `reference`, with its type where it has one.
    fn object(&mut self, reference: Reference, typing: Option<Typing>) -> Result<(), Broken> {
        let number = reference.number;
        if self
            .reached
            .get(&number)
            .is_some_and(|typed| *typed || typing.is_none())
        {
            return Ok(());
        }
        self.reached.insert(number, typing.is_some());
        let written = self.written.get(&number).map(|(own, _)| *own);
        let Some(object) = self
            .written
            .get(&number)
            .map(|(_, object)| Arc::clone(object))
            .or_else(|| self.source.object(reference))
        else {
            return Ok(());
        };
        let Some(typing) = typing else {
            match object.as_ref() {
                Indirect::Object(value) => self.untyped_within(value),
                Indirect::Stream(stream) => {
                    self.untyped_within(&Object::Dictionary(stream.dictionary().clone()));
                }
            }
            return Ok(());
        };
        let earlier = written.and_then(|own| {
            self.untyped -= 1;
            self.source.earlier(own)
        });
        let judged = written.map(|_| number);
        match (typing, object.as_ref()) {
            (Typing::Tree(links), _) => self.tree(object.dictionary(), links, 0),
            (Typing::Model(definition), Indirect::Stream(stream)) => {
                let before = match earlier.as_ref() {
                    Some(Indirect::Stream(before)) => Some(before.dictionary()),
                    _ => None,
                };
                self.dictionary(
                    stream.dictionary(),
                    before,
                    true,
                    Frame {
                        definition,
                        judged,
                        depth: 0,
                    },
                )
            }
            (Typing::Model(definition), Indirect::Object(value)) => {
                let before = match earlier.as_ref() {
                    Some(Indirect::Object(before)) => Some(before),
                    _ => None,
                };
                self.container(
                    value,
                    before,
                    Frame {
                        definition,
                        judged,
                        depth: 0,
                    },
                )
            }
        }
    }

    /// The visit of `value`, a dictionary or an array of `frame`'s type,
    /// `before` the value it had as last saved.
    fn container(
        &mut self,
        value: &Object,
        before: Option<&Object>,
        frame: Frame,
    ) -> Result<(), Broken> {
        match value {
            Object::Dictionary(dictionary) => self.dictionary(
                dictionary,
                before.and_then(Object::as_dictionary),
                false,
                frame,
            ),
            Object::Array(items) => {
                let before = match before {
                    Some(Object::Array(before)) => Some(before.as_slice()),
                    _ => None,
                };
                self.array(items, before, frame)
            }
            other => {
                self.untyped_within(other);
                Ok(())
            }
        }
    }

    /// The visit of `dictionary` -- a stream's where `stream` -- of
    /// `frame`'s type, `before` the dictionary as last saved.
    fn dictionary(
        &mut self,
        dictionary: &Dictionary,
        before: Option<&Dictionary>,
        stream: bool,
        frame: Frame,
    ) -> Result<(), Broken> {
        self.deep(frame)?;
        for (key, value) in dictionary.entries() {
            let earlier = before.and_then(|before| before.get(key.as_bytes()));
            let judged = frame.judged.filter(|_| earlier != Some(value));
            self.path.push(Segment::Key(key.clone()));
            let row = frame.definition.key(key.as_bytes());
            let result = self.entry(
                Holder::Dictionary(dictionary),
                row,
                value,
                earlier,
                Frame { judged, ..frame },
            );
            self.path.pop();
            result?;
        }
        let Some(object) = frame.judged else {
            return Ok(());
        };
        let holder = Holder::Dictionary(dictionary);
        let missing = frame.definition.rows.iter().find_map(|row| match row.key {
            Key::Name(key)
                if dictionary.get(key.as_bytes()).is_none()
                    && !(stream && key == "Length")
                    && self.required(row, holder, frame.definition)
                    && !(row.inheritable && self.inherited(dictionary, key.as_bytes()))
                    && before.is_none_or(|before| before.get(key.as_bytes()).is_some()) =>
            {
                Some(Segment::Key(Name::from(key)))
            }
            _ => None,
        });
        missing.map_or(Ok(()), |segment| {
            Err(self.broken_at(segment, object, frame.definition, Rule::Missing))
        })
    }

    /// The visit of the array `items` of `frame`'s type, `before` the
    /// array as last saved.
    fn array(
        &mut self,
        items: &[Object],
        before: Option<&[Object]>,
        frame: Frame,
    ) -> Result<(), Broken> {
        self.deep(frame)?;
        for (index, item) in items.iter().enumerate() {
            let earlier = before.and_then(|before| before.get(index));
            let judged = frame.judged.filter(|_| earlier != Some(item));
            self.path.push(Segment::Index(index));
            let row = frame.definition.element(index);
            let result = match (row, judged) {
                (None, Some(object)) => Err(self.broken(object, frame.definition, Rule::Beyond)),
                _ => self.entry(
                    Holder::Array(items),
                    row,
                    item,
                    earlier,
                    Frame { judged, ..frame },
                ),
            };
            self.path.pop();
            result?;
        }
        let Some(object) = frame.judged else {
            return Ok(());
        };
        let holder = Holder::Array(items);
        let group = frame.definition.group();
        let first = group.first().map_or(0, |(first, _)| *first);
        // A repeating group is required whole: its next element, where the
        // last group stops short.
        let short =
            items.len() > first && !(items.len() - first).is_multiple_of(group.len().max(1));
        let missing = frame.definition.rows.iter().find_map(|row| {
            let index = match row.key {
                Key::Index(index) => index,
                Key::Repeat(_) if short => items.len(),
                Key::Repeat(_) | Key::Name(_) | Key::Any => return None,
            };
            (index >= items.len()
                && self.required(row, holder, frame.definition)
                && before.is_none_or(|before| before.len() > index))
            .then_some(index)
        });
        missing.map_or(Ok(()), |index| {
            Err(self.broken_at(
                Segment::Index(index),
                object,
                frame.definition,
                Rule::Missing,
            ))
        })
    }

    /// The refusal of a nesting deeper than the reader reads, where
    /// `frame` is judged; a frame not judged is not followed deeper.
    fn deep(&self, frame: Frame) -> Result<(), Broken> {
        match frame.judged {
            Some(object) if frame.depth > self.nesting => {
                Err(self.broken(object, frame.definition, Rule::Nested))
            }
            _ => Ok(()),
        }
    }

    /// The visit of `value`, held at a key or an element of `holder` whose
    /// row is `row`, `earlier` its value as last saved; judged where
    /// `frame` says.
    fn entry(
        &mut self,
        holder: Holder<'_>,
        row: Option<&'static Row>,
        value: &Object,
        earlier: Option<&Object>,
        frame: Frame,
    ) -> Result<(), Broken> {
        let Some(row) = row.filter(|_| frame.depth <= self.nesting) else {
            self.untyped_within(value);
            return Ok(());
        };
        if let Some(object) = frame.judged {
            if row.since > self.version {
                return Err(self.broken(object, frame.definition, Rule::Introduced(row.since)));
            }
            if let Some(deprecated) = row
                .deprecated
                .filter(|deprecated| *deprecated <= self.version)
            {
                return Err(self.broken(object, frame.definition, Rule::Deprecated(deprecated)));
            }
        }
        let read = matches!(value, Object::Reference(reference)
            if frame.judged.is_some() || row.kinds.len() > 1 || self.written.contains_key(&reference.number));
        let held = self.resolved(value, read);
        let view = View::of(value, held.as_deref(), read);
        let kind = row.kinds.iter().find(|kind| {
            (frame.judged.is_none() || kind.window.holds(self.version))
                && self.matches(kind.basic, view)
        });
        let Some(kind) = kind else {
            return self.mistyped(row, value, frame);
        };
        if let Some(object) = frame.judged {
            self.judge(holder, kind, value, view, frame)
                .map_err(|rule| self.broken(object, frame.definition, rule))?;
        }
        self.descend(kind, value, view, earlier, frame)
    }

    /// What follows a value of none of `row`'s types: its refusal where
    /// it is judged, or where it refers to a written object that was of
    /// one of them as last saved, or is new; else its references followed
    /// without a type.
    fn mistyped(&mut self, row: &Row, value: &Object, frame: Frame) -> Result<(), Broken> {
        if let Some(object) = frame.judged {
            return Err(self.broken(object, frame.definition, Rule::Mistyped));
        }
        if let Object::Reference(reference) = value
            && let Some(own) = self.written.get(&reference.number).map(|(own, _)| *own)
        {
            let earlier = self.source.earlier(own);
            let matched = earlier.as_ref().is_none_or(|earlier| {
                row.kinds
                    .iter()
                    .any(|kind| self.matches(kind.basic, View::of(value, Some(earlier), true)))
            });
            if matched {
                return Err(Broken {
                    object: reference.number,
                    key: None,
                    definition: None,
                    rule: Rule::Mistyped,
                });
            }
        }
        self.untyped_within(value);
        Ok(())
    }

    /// The rule of `kind` that `value` -- read as `view` -- breaks, held
    /// at a key or an element of `holder`: its direct or indirect form, or
    /// its possible values.
    fn judge(
        &self,
        holder: Holder<'_>,
        kind: &Kind,
        value: &Object,
        view: View<'_>,
        frame: Frame,
    ) -> Result<(), Rule> {
        let asked = match kind.indirection {
            Indirection::Either => None,
            Indirection::Indirect => Some(true),
            Indirection::Direct => Some(false),
            Indirection::IndirectWhere(condition) => self
                .holds(condition, holder, frame.definition)
                .then_some(true),
            Indirection::DirectWhere(condition) => self
                .holds(condition, holder, frame.definition)
                .then_some(false),
        };
        // A tree's row says how its values are held, not its root.
        let tree = matches!(kind.basic, Basic::NameTree | Basic::NumberTree);
        let reference = matches!(value, Object::Reference(_));
        match asked.filter(|_| !tree) {
            Some(true) if !reference => return Err(Rule::NotIndirect),
            Some(false) if reference => return Err(Rule::NotDirect),
            _ => {}
        }
        if self.possible(kind, view) {
            Ok(())
        } else {
            Err(Rule::Impossible)
        }
    }

    /// Whether `view` is among `kind`'s possible values in the file's
    /// version, or `kind` restricts none.
    fn possible(&self, kind: &Kind, view: View<'_>) -> bool {
        kind.values.is_none_or(|values| {
            view.object().is_some_and(|found| {
                values.iter().any(|possible| {
                    possible.window.holds(self.version) && evaluate::admits(possible.value, found)
                })
            })
        })
    }

    /// The visit of what `value`, of `kind`, leads to: the object it
    /// refers to queued with its type, a direct dictionary or array of a
    /// linked type visited, `earlier` its value as last saved.
    fn descend(
        &mut self,
        kind: &Kind,
        value: &Object,
        view: View<'_>,
        earlier: Option<&Object>,
        frame: Frame,
    ) -> Result<(), Broken> {
        let tree = matches!(kind.basic, Basic::NameTree | Basic::NumberTree);
        match value {
            Object::Reference(reference) if self.reached.get(&reference.number) != Some(&true) => {
                let typing = if tree {
                    Some(Typing::Tree(kind.links))
                } else {
                    self.choose(kind.links, value, view).map(Typing::Model)
                };
                self.queue.push_back((*reference, typing));
                Ok(())
            }
            Object::Dictionary(node) if tree => self.tree(Some(node), kind.links, frame.depth + 1),
            // A rectangle and a matrix are arrays of no linked type; their
            // numbers are judged by their kind.
            Object::Dictionary(_) | Object::Array(_) => {
                let Some(definition) = self.choose(kind.links, value, view) else {
                    self.untyped_within(value);
                    return Ok(());
                };
                self.container(
                    value,
                    earlier,
                    Frame {
                        definition,
                        depth: frame.depth + 1,
                        ..frame
                    },
                )
            }
            _ => Ok(()),
        }
    }

    /// The type of `links` that `value`, read as `view`, is: the one link,
    /// or `TestGrammar`'s choice among several.
    fn choose(
        &self,
        links: &'static [&'static str],
        value: &Object,
        view: View<'_>,
    ) -> Option<&'static Type> {
        let candidates: Vec<&'static Type> =
            links.iter().filter_map(|link| table::find(link)).collect();
        if candidates.len() < 2 {
            return candidates.first().copied();
        }
        let held = self.resolved(value, matches!(view, View::Unresolved));
        let view = match view {
            View::Unresolved => View::of(value, held.as_deref(), true),
            read => read,
        };
        self.chosen(&candidates, view.holder().unwrap_or(Holder::Array(&[])))
    }

    /// The visit of a node of a name or number tree whose values are of
    /// `links`' types: its kids queued as nodes, its values with their
    /// types; nothing of it judged.
    fn tree(
        &mut self,
        node: Option<&Dictionary>,
        links: &'static [&'static str],
        depth: usize,
    ) -> Result<(), Broken> {
        let Some(node) = node.filter(|_| depth <= self.nesting) else {
            return Ok(());
        };
        let items = |key: &[u8]| match node.get(key) {
            Some(Object::Array(items)) => items.as_slice(),
            _ => &[],
        };
        for kid in items(b"Kids") {
            match kid {
                Object::Reference(reference)
                    if self.reached.get(&reference.number) != Some(&true) =>
                {
                    self.queue
                        .push_back((*reference, Some(Typing::Tree(links))));
                }
                Object::Dictionary(kid) => self.tree(Some(kid), links, depth + 1)?,
                other => self.untyped_within(other),
            }
        }
        let values = items(b"Names")
            .iter()
            .chain(items(b"Nums"))
            .skip(1)
            .step_by(2);
        let kind = Kind {
            links,
            ..Kind::BASE
        };
        let frame = Frame {
            definition: &NO_TYPE,
            judged: None,
            depth,
        };
        for value in values {
            self.descend(&kind, value, View::Unresolved, None, frame)?;
        }
        Ok(())
    }

    /// Every reference within `value` queued without a type, at any depth,
    /// without recursion.
    fn untyped_within(&mut self, value: &Object) {
        let mut pending = vec![value];
        while let Some(each) = pending.pop() {
            match each {
                Object::Reference(reference) if !self.reached.contains_key(&reference.number) => {
                    self.queue.push_back((*reference, None));
                }
                Object::Array(items) => pending.extend(items),
                Object::Dictionary(dictionary) => {
                    pending.extend(dictionary.entries().map(|(_, value)| value));
                }
                _ => {}
            }
        }
    }

    /// What `value` refers to, where it is a reference and is to be `read`.
    fn resolved(&self, value: &Object, read: bool) -> Option<Arc<Indirect>> {
        match value {
            Object::Reference(reference) if read => self.source.object(*reference),
            _ => None,
        }
    }

    /// Whether `view` is of the model's type `basic`: a value not read is
    /// taken as of any.
    fn matches(&self, basic: Basic, view: View<'_>) -> bool {
        let object = match view {
            View::Unresolved => return true,
            View::Stream(_) => return basic == Basic::Stream,
            View::Missing => return basic == Basic::Null,
            View::Direct(object) => object,
        };
        match (basic, object) {
            (Basic::Array, Object::Array(_))
            | (Basic::Boolean, Object::Boolean(_))
            | (Basic::Bitmask | Basic::Integer | Basic::Number, Object::Integer(_))
            | (Basic::Number, Object::Real(_))
            | (Basic::Name, Object::Name(_))
            | (Basic::Null, Object::Null)
            | (Basic::Dictionary | Basic::NameTree | Basic::NumberTree, Object::Dictionary(_))
            | (Basic::String | Basic::StringByte | Basic::StringText, Object::String(_)) => true,
            (Basic::StringAscii, Object::String(string)) => string.as_bytes().is_ascii(),
            (Basic::Date, Object::String(string)) => evaluate::date(string.as_bytes()),
            (Basic::Rectangle, Object::Array(items)) => items.len() == 4 && self.numbers(items),
            (Basic::Matrix, Object::Array(items)) => items.len() == 6 && self.numbers(items),
            _ => false,
        }
    }

    /// Whether every one of `items` is a number, or refers to one.
    fn numbers(&self, items: &[Object]) -> bool {
        items.iter().all(|item| match item {
            Object::Reference(reference) => self
                .source
                .object(*reference)
                .is_some_and(|object| matches!(object.as_ref(), Indirect::Object(number) if evaluate::number(number).is_some())),
            direct => evaluate::number(direct).is_some(),
        })
    }

    /// Whether `row` requires its key or element of `holder`, of the type
    /// `definition`, in the file's version.
    fn required(&self, row: &Row, holder: Holder<'_>, definition: &Type) -> bool {
        row.since <= self.version && self.holds(&row.required, holder, definition)
    }

    /// Whether `expression` is true of `holder`, of the type `definition`.
    fn holds(&self, expression: &Expression, holder: Holder<'_>, definition: &Type) -> bool {
        self.evaluate(expression, holder, definition) == Some(true)
    }

    /// The value of `expression` of `holder`, of the type `definition`:
    /// true, false, or unknown.
    fn evaluate(
        &self,
        expression: &Expression,
        holder: Holder<'_>,
        definition: &Type,
    ) -> Option<bool> {
        let version = |inner: &Expression, holds: bool| {
            if holds {
                self.evaluate(inner, holder, definition)
            } else {
                Some(false)
            }
        };
        match expression {
            Expression::True => Some(true),
            Expression::False => Some(false),
            Expression::Unknown => None,
            Expression::Present(key) => Some(holder.get(key).is_some()),
            Expression::Not(inner) => self.evaluate(inner, holder, definition).map(|value| !value),
            Expression::All(each) => evaluate::all(
                each.iter()
                    .map(|inner| self.evaluate(inner, holder, definition)),
            ),
            Expression::Any(each) => evaluate::any(
                each.iter()
                    .map(|inner| self.evaluate(inner, holder, definition)),
            ),
            Expression::Compare(key, comparison, value) => self
                .value_of(key, holder, definition)
                .and_then(|found| evaluate::compare(&found, *comparison, *value)),
            Expression::Contains(key, value) => Some(
                self.value_of(key, holder, definition)
                    .is_some_and(|found| evaluate::contains(&found, *value)),
            ),
            Expression::Since(at, inner) => version(inner, self.version >= *at),
            Expression::Before(at, inner) => version(inner, self.version < *at),
            Expression::Only(at, inner) => version(inner, self.version == *at),
        }
    }

    /// The value of `key` in `holder`, what it refers to where it is a
    /// reference to no stream; where it is absent, its default in the
    /// type `definition`.
    fn value_of(&self, key: &str, holder: Holder<'_>, definition: &Type) -> Option<Object> {
        match holder.get(key) {
            Some(Object::Reference(reference)) => match self.source.object(*reference)?.as_ref() {
                Indirect::Object(object) => Some(object.clone()),
                Indirect::Stream(_) => None,
            },
            Some(found) => Some(found.clone()),
            None => definition
                .key(key.as_bytes())?
                .default
                .and_then(evaluate::object_of),
        }
    }

    /// Whether a page's ancestor in the page tree -- `/Parent` after
    /// `/Parent` from `dictionary`, none twice -- holds `key`.
    fn inherited(&self, dictionary: &Dictionary, key: &[u8]) -> bool {
        let mut seen = HashSet::new();
        let mut parent = dictionary.reference(b"Parent");
        while let Some(reference) = parent.filter(|reference| seen.insert(reference.number)) {
            let ancestor = self.source.object(reference);
            match ancestor.as_deref().and_then(Indirect::dictionary) {
                Some(ancestor) if ancestor.get(key).is_some() => return true,
                Some(ancestor) => parent = ancestor.reference(b"Parent"),
                None => parent = None,
            }
        }
        false
    }

    /// The refusal of the written object `object`, judged as
    /// `definition`, by `rule`, at the path walked.
    fn broken(&self, object: u32, definition: &'static Type, rule: Rule) -> Broken {
        let mut key = std::string::String::new();
        for segment in &self.path {
            match segment {
                Segment::Key(name) => {
                    key.push('/');
                    key.push_str(&std::string::String::from_utf8_lossy(name.as_bytes()));
                }
                Segment::Index(index) => {
                    let _ = write!(key, "[{index}]");
                }
            }
        }
        Broken {
            object,
            key: Some(key).filter(|key| !key.is_empty()),
            definition: Some(definition.name),
            rule,
        }
    }

    /// [`Self::broken`], one step further than the path walked.
    fn broken_at(
        &mut self,
        segment: Segment,
        object: u32,
        definition: &'static Type,
        rule: Rule,
    ) -> Broken {
        self.path.push(segment);
        let broken = self.broken(object, definition, rule);
        self.path.pop();
        broken
    }
}

#[cfg(test)]
mod tests;
