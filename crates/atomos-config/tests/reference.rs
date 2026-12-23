// SPDX-License-Identifier: Apache-2.0

//! The reference configuration (M3.8), `docs/schema/reference/`: a project
//! whose files write every field of the schema, each with what it means and
//! its default.
//!
//! Complete by the schema's own types: they are walked here as the reader
//! reads a file, through serde, and never from a list kept by hand -- a
//! machine's file against the type every machine's file is read as, the
//! project's file against the project's -- so a field added to the schema and
//! not to the file of its kind in the reference fails this test. A field the
//! reference writes under a name the schema no longer has is refused as it is
//! read, by `configurations.rs`. The few fields the types read that a file
//! may not write -- a project's test's `on` and `by`, read into the type a
//! machine's test is too, and the keys the language once had whose function
//! left it (`atomos_config::schema::removed`) -- are each shown to be
//! refused, by a file of that kind that writes it.
//!
//! That the reference passes the check, as `atomos validate` reads it short
//! of the clock and the files on the disk, is the test of every configuration
//! the repository keeps (`configurations.rs`), which reads it with the
//! examples; the clock is this file's: the administrators' keys it shows are
//! a year's, and a test fails a month before their day.

mod common;

use std::cell::Cell;
use std::collections::BTreeSet;
use std::path::Path;

use atomos_config::error::Error;
use atomos_config::project::{self, MachineFile, Project};
use atomos_yaml::Span;
use atomos_yaml::events::Event;
use serde::de::{self, DeserializeOwned, DeserializeSeed, IntoDeserializer, MapAccess, SeqAccess};
use serde::{Deserialize, Deserializer};

use common::refusals::refused_at;

/// The reference, from this crate's directory: a path ci/affected.py reads,
/// so that a change to it runs this test again (M0.27).
const REFERENCE: &str = "../../docs/schema/reference";

/// The step from a list to its entries, which a file's path does not write:
/// `pools.name` is the name of every pool.
const ELEMENT: &str = "[]";

/// The step from a map whose keys the operator names -- a variable -- to
/// its entries, which stands for any such key.
const ANY: &str = "*";

/// The key the walk hands a block to learn which fields it reads: one no
/// block has, as no field is written with a hyphen.
const PROBE: &str = "reference-probe";

/// What the walk found at the place it was sent to.
#[derive(Debug, Clone, Copy)]
enum Found {
    /// A block, and the fields its type reads.
    Fields(&'static [&'static str]),
    /// A map whose keys the file names.
    Entries,
    /// A list.
    Element,
    /// One of a choice of variants, each written as its own name -- with
    /// what it carries below it, where it carries something.
    Variants(&'static [&'static str]),
}

thread_local! {
    /// What the reader showed of the place the walk was sent to, before it
    /// was halted.
    static FOUND: Cell<Option<Found>> = const { Cell::new(None) };
    /// Whether the place is a variant that carries nothing: written as its
    /// name alone, a value.
    static BARE: Cell<bool> = const { Cell::new(false) };
    /// Whether a reader refused what it was handed in words of its own,
    /// rather than as serde says a field, a variant or a type it does not
    /// read.
    static WORDED: Cell<bool> = const { Cell::new(false) };
}

/// How the walk ends every read: once the reader has shown what it reads at
/// the place the walk was sent to, or refused what it was handed there.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct Halt(String);

impl de::Error for Halt {
    fn custom<T: std::fmt::Display>(message: T) -> Self {
        WORDED.set(true);
        Self(message.to_string())
    }

    /// A value's reader, handed a map or a list: the place is a value.
    fn invalid_type(found: de::Unexpected<'_>, expected: &dyn de::Expected) -> Self {
        Self(format!("{found}, where {expected} is read"))
    }

    fn invalid_value(found: de::Unexpected<'_>, expected: &dyn de::Expected) -> Self {
        Self(format!("{found}, where {expected} is read"))
    }

    fn invalid_length(length: usize, expected: &dyn de::Expected) -> Self {
        Self(format!("{length} entries, where {expected} is read"))
    }

    fn missing_field(field: &'static str) -> Self {
        Self(format!("{field} missing"))
    }

    /// The variants a choice reads, where it is reached through a reader
    /// that hands it the probe as a variant's name -- as `Spanned` does.
    fn unknown_variant(variant: &str, expected: &'static [&'static str]) -> Self {
        FOUND.set(Some(Found::Variants(expected)));
        Self(format!("{variant} is no variant of the choice"))
    }

    /// The fields a block reads: what its type says when it is handed a key
    /// it does not read, every block refusing a key it does not know.
    fn unknown_field(field: &str, expected: &'static [&'static str]) -> Self {
        FOUND.set(Some(Found::Fields(expected)));
        Self(format!("{field} is no field of the block"))
    }
}

/// What the walk offers a place whose type says only that it reads
/// something -- a value of its own reader, or a value wrapped in where it
/// was written: a map first, and a list where that is refused.
#[derive(Debug, Clone, Copy)]
enum Offer {
    Map,
    List,
}

/// A place of a file, on the way to the one the walk was sent to: the steps
/// still to take there.
struct Walker<'a> {
    rest: &'a [String],
    offer: Offer,
}

impl Walker<'_> {
    /// A map at a place on the way, holding the one key the next step names,
    /// or -- at the place itself -- the probe.
    fn map<'de, V: de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Halt> {
        match self.rest.split_first() {
            None => visitor.visit_map(Probe),
            Some((step, rest)) if step != ELEMENT => visitor.visit_map(Entry {
                key: Some(step),
                value: Some(Walker {
                    rest,
                    offer: self.offer,
                }),
            }),
            Some(_) => Err(Halt("a list, where a map is read".to_owned())),
        }
    }

    /// A list at a place on the way, holding the one entry the next step
    /// goes into, or -- at the place itself -- the probe.
    fn list<'de, V: de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Halt> {
        match self.rest.split_first() {
            None => visitor.visit_seq(Probe),
            Some((step, rest)) if step == ELEMENT => visitor.visit_seq(Element {
                value: Some(Walker {
                    rest,
                    offer: self.offer,
                }),
            }),
            Some(_) => Err(Halt("a map, where a list is read".to_owned())),
        }
    }
}

/// A value read by a reader of its own -- a size, a name, a word -- which
/// holds no field: the walk ends there.
macro_rules! value {
    ($($method:ident),* $(,)?) => {
        $(fn $method<V: de::Visitor<'de>>(self, _: V) -> Result<V::Value, Halt> {
            Err(Halt("a value".to_owned()))
        })*
    };
}

impl<'de> Deserializer<'de> for Walker<'_> {
    type Error = Halt;

    fn deserialize_any<V: de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Halt> {
        let next = self.rest.first().map(String::as_str);
        match (next, self.offer) {
            (Some(ELEMENT), _) | (None, Offer::List) => self.list(visitor),
            (Some(_), _) | (None, Offer::Map) => self.map(visitor),
        }
    }

    /// A block -- or a value with where it was written, `Spanned`, which
    /// wraps the same place, written nowhere.
    fn deserialize_struct<V: de::Visitor<'de>>(
        self,
        name: &'static str,
        _: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Halt> {
        if name == atomos_yaml::SPANNED_NAME {
            return visitor.visit_map(Wrapped {
                value: Some(self),
                placed: false,
            });
        }
        self.map(visitor)
    }

    fn deserialize_map<V: de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Halt> {
        self.map(visitor)
    }

    fn deserialize_seq<V: de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Halt> {
        self.list(visitor)
    }

    fn deserialize_tuple<V: de::Visitor<'de>>(
        self,
        _: usize,
        visitor: V,
    ) -> Result<V::Value, Halt> {
        self.list(visitor)
    }

    fn deserialize_tuple_struct<V: de::Visitor<'de>>(
        self,
        _: &'static str,
        _: usize,
        visitor: V,
    ) -> Result<V::Value, Halt> {
        self.list(visitor)
    }

    /// Optional, or written: the same place either way.
    fn deserialize_option<V: de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Halt> {
        visitor.visit_some(self)
    }

    /// Where a value was written -- `Spanned` -- wraps the same place.
    fn deserialize_newtype_struct<V: de::Visitor<'de>>(
        self,
        _: &'static str,
        visitor: V,
    ) -> Result<V::Value, Halt> {
        visitor.visit_newtype_struct(self)
    }

    /// Nothing, where a variant that carries nothing is read through a map
    /// of one entry -- as `Spanned` hands it on.
    fn deserialize_unit<V: de::Visitor<'de>>(self, _: V) -> Result<V::Value, Halt> {
        BARE.set(self.rest.is_empty());
        Err(Halt("nothing".to_owned()))
    }

    fn deserialize_unit_struct<V: de::Visitor<'de>>(
        self,
        _: &'static str,
        _: V,
    ) -> Result<V::Value, Halt> {
        Err(Halt("a value".to_owned()))
    }

    /// A choice of variants: at the place itself, which; on the way, the
    /// one the next step names.
    fn deserialize_enum<V: de::Visitor<'de>>(
        self,
        _: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Halt> {
        match self.rest.split_first() {
            None => {
                FOUND.set(Some(Found::Variants(variants)));
                Err(Halt("a choice of variants".to_owned()))
            }
            Some((step, rest)) => visitor.visit_enum(Variant {
                name: step,
                within: Walker {
                    rest,
                    offer: self.offer,
                },
            }),
        }
    }

    value!(
        deserialize_bool,
        deserialize_i8,
        deserialize_i16,
        deserialize_i32,
        deserialize_i64,
        deserialize_u8,
        deserialize_u16,
        deserialize_u32,
        deserialize_u64,
        deserialize_f32,
        deserialize_f64,
        deserialize_char,
        deserialize_str,
        deserialize_string,
        deserialize_bytes,
        deserialize_byte_buf,
        deserialize_identifier,
        deserialize_ignored_any,
    );
}

/// The variant a step names, on the way to the place the walk was sent to.
struct Variant<'a> {
    name: &'a String,
    within: Walker<'a>,
}

impl<'de, 'a> de::EnumAccess<'de> for Variant<'a> {
    type Error = Halt;
    type Variant = Walker<'a>;

    fn variant_seed<V: DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> Result<(V::Value, Walker<'a>), Halt> {
        let chosen = seed.deserialize(self.name.as_str().into_deserializer())?;
        Ok((chosen, self.within))
    }
}

/// What a variant carries, below its name.
impl<'de> de::VariantAccess<'de> for Walker<'_> {
    type Error = Halt;

    fn unit_variant(self) -> Result<(), Halt> {
        BARE.set(true);
        Err(Halt("a variant that carries nothing".to_owned()))
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, seed: T) -> Result<T::Value, Halt> {
        seed.deserialize(self)
    }

    fn tuple_variant<V: de::Visitor<'de>>(self, _: usize, visitor: V) -> Result<V::Value, Halt> {
        self.list(visitor)
    }

    fn struct_variant<V: de::Visitor<'de>>(
        self,
        _: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Halt> {
        self.map(visitor)
    }
}

/// A map of one entry, on the way to the place the walk was sent to.
struct Entry<'a> {
    key: Option<&'a String>,
    value: Option<Walker<'a>>,
}

impl<'de> MapAccess<'de> for Entry<'_> {
    type Error = Halt;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Halt> {
        self.key
            .take()
            .map(|key| seed.deserialize(key.as_str().into_deserializer()))
            .transpose()
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Halt> {
        let value = self
            .value
            .take()
            .ok_or_else(|| Halt("one value".to_owned()))?;
        seed.deserialize(value)
    }
}

/// A value with where it was written: nowhere, and then the same place.
struct Wrapped<'a> {
    value: Option<Walker<'a>>,
    /// Whether the place it was written was handed out.
    placed: bool,
}

impl<'de> MapAccess<'de> for Wrapped<'_> {
    type Error = Halt;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Halt> {
        let key = if self.placed {
            atomos_yaml::SPANNED_VALUE
        } else {
            atomos_yaml::SPANNED_DEFINED
        };
        seed.deserialize(key.into_deserializer()).map(Some)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Halt> {
        if !self.placed {
            self.placed = true;
            let nowhere = [0_u64; 3].into_iter();
            return seed.deserialize(de::value::SeqDeserializer::new(nowhere));
        }
        let value = self
            .value
            .take()
            .ok_or_else(|| Halt("one value".to_owned()))?;
        seed.deserialize(value)
    }
}

/// A list of one entry, on the way to the place the walk was sent to.
struct Element<'a> {
    value: Option<Walker<'a>>,
}

impl<'de> SeqAccess<'de> for Element<'_> {
    type Error = Halt;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Halt> {
        self.value
            .take()
            .map(|value| seed.deserialize(value))
            .transpose()
    }
}

/// What the place the walk was sent to is handed: a key no block reads, or
/// a list -- and what its reader asks of it next says what it is.
struct Probe;

impl<'de> MapAccess<'de> for Probe {
    type Error = Halt;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Halt> {
        seed.deserialize(PROBE.into_deserializer()).map(Some)
    }

    /// The probe taken as a key: a map whose keys the file names.
    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, _: V) -> Result<V::Value, Halt> {
        FOUND.set(Some(Found::Entries));
        Err(Halt("a key of the file's own".to_owned()))
    }
}

impl<'de> SeqAccess<'de> for Probe {
    type Error = Halt;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        _: T,
    ) -> Result<Option<T::Value>, Halt> {
        FOUND.set(Some(Found::Element));
        Err(Halt("an entry".to_owned()))
    }
}

/// What the reader of a file showed at a place.
struct Seen {
    found: Option<Found>,
    /// Whether a variant there carries nothing.
    bare: bool,
    /// Whether a reader refused in words of its own.
    worded: bool,
}

/// What a file of type `T` reads at `place`, the steps to it from the top.
fn seen<T: DeserializeOwned>(place: &[String], offer: Offer) -> Seen {
    FOUND.set(None);
    BARE.set(false);
    WORDED.set(false);
    let read = T::deserialize(Walker { rest: place, offer });
    assert!(
        read.is_err(),
        "a read the walk sent to {place:?} ended, and every one ends halted"
    );
    Seen {
        found: FOUND.take(),
        bare: BARE.take(),
        worded: WORDED.take(),
    }
}

/// Every field a file of type `T` reads, by its path, `pools.name`
/// as `["storage", "pools", "name"]`, a key the file names as [`ANY`], a
/// variant that carries something as a field of its own; and the places of
/// the maps whose keys the file names.
fn schema<T: DeserializeOwned>() -> (BTreeSet<Vec<String>>, BTreeSet<Vec<String>>) {
    let (mut fields, mut named) = (BTreeSet::new(), BTreeSet::new());
    // Each place, and whether its last step chose a variant.
    let mut places: Vec<(Vec<String>, bool)> = vec![(Vec::new(), false)];
    while let Some((place, variant)) = places.pop() {
        assert!(
            place.len() < 16,
            "the schema nests deeper than any file: {place:?}"
        );
        let deeper = |step: &str| {
            let mut next = place.clone();
            next.push(step.to_owned());
            next
        };
        let mut shown = seen::<T>(&place, Offer::Map);
        if shown.found.is_none() {
            let list = seen::<T>(&place, Offer::List);
            if list.found.is_some() {
                shown = list;
            }
        }
        // A variant is written as its name, and is a field where something
        // is written below it; one that carries nothing is a value.
        if variant && !shown.bare {
            fields.insert(written(&place));
        }
        match shown.found {
            Some(Found::Fields(read)) => {
                for field in read {
                    fields.insert(written(&deeper(field)));
                    places.push((deeper(field), false));
                }
            }
            // A value that is any value YAML holds -- a variable's -- is a
            // map of the file's own below one: no field is under it.
            Some(Found::Entries) if !place.iter().any(|step| step == ANY) => {
                named.insert(written(&place));
                places.push((deeper(ANY), false));
            }
            Some(Found::Element) => places.push((deeper(ELEMENT), false)),
            Some(Found::Variants(variants)) => {
                places.extend(variants.iter().map(|variant| (deeper(variant), true)));
            }
            // A reader that refused what it was handed in words of its own
            // may be a block that hides its fields from the walk, and from
            // this test -- but a removed key, which refuses whatever is
            // written there, naming the decision that took it.
            None => assert!(
                !shown.worded || removed(&written(&place)),
                "a reader at {place:?} refuses a key without naming the fields it reads: \
                 refuse it with serde's `unknown_field`, as `deny_unknown_fields` does"
            ),
            Some(Found::Entries) => {}
        }
    }
    (fields, named)
}

/// A place as a file writes its path: a list's entries are where the list is.
fn written(place: &[String]) -> Vec<String> {
    place
        .iter()
        .filter(|step| *step != ELEMENT)
        .cloned()
        .collect()
}

/// Which kind of file a field is written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A machine's, `<name>.atomos.yaml`, read as the type every machine's
    /// file is read as: its networks what the machine has on the project's.
    Machine,
    /// The project's, `atomos.project.yaml`.
    Project,
}

/// The project's blocks that are a machine's own type -- its tests, each a
/// machine's own kind -- whose fields a machine's file writes: the project's
/// file writes of them what is the project's alone, `on` and `machine`.
const A_MACHINE_S_OWN: &[&str] = &["tests"];

/// Every field the schema reads in a file of `kind`, by the paths it writes
/// them under: `networks.role` a machine's, `networks.range` the project's.
fn every_field(kind: Kind) -> BTreeSet<Vec<String>> {
    let (fields, named) = match kind {
        Kind::Machine => schema::<MachineFile>(),
        Kind::Project => schema::<Project>(),
    };
    // The one value of any shape is a variable's `value`, which is data
    // (decision 0282, rule S1): no map is keyed by what the operator names.
    // Another would be a block that takes any key -- every block refuses a
    // key it does not know -- or one this walk does not know to look under.
    assert_eq!(
        named,
        BTreeSet::from([vec!["variables".to_owned(), "value".to_owned()]])
    );
    fields
}

/// Every path the reference's files of `kind` write a key at.
fn reference(kind: Kind) -> BTreeSet<Vec<String>> {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join(REFERENCE);
    let mut files: Vec<_> = std::fs::read_dir(&directory)
        .expect("the reference is there")
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| match kind {
                    Kind::Machine => name.ends_with(".atomos.yaml"),
                    Kind::Project => name == project::FILE,
                })
        })
        .collect();
    files.sort();
    assert!(!files.is_empty(), "a file of each kind: {kind:?}");
    let mut out = BTreeSet::new();
    for file in files {
        let text = std::fs::read_to_string(&file).expect("readable");
        let read = atomos_yaml::events::read(&text).unwrap_or_else(|error| {
            panic!(
                "{} does not read: {}",
                file.display(),
                atomos_error::said(&error)
            )
        });
        let tree = Tree::of(&read, &mut 0);
        keys(&tree, &[], &mut out);
    }
    out
}

/// A file read as its keys and nothing else.
#[derive(Debug)]
enum Tree {
    Map(Vec<(String, Tree)>),
    List(Vec<Tree>),
    Scalar,
}

impl Tree {
    /// The node of `read`, the events of a file, from `at`, comments passed
    /// over; `at` moved past it. Its shape alone: a key is its text, and a
    /// scalar whatever it says -- a field's type reads it, and a value of
    /// any kind would refuse a word another reader of YAML types (Q-525).
    fn of(read: &[(Event<'_>, Span)], at: &mut usize) -> Self {
        let next = |at: &mut usize| loop {
            let (event, _) = &read[*at];
            *at += 1;
            if !matches!(event, Event::Comment(_)) {
                return event;
            }
        };
        match next(at) {
            Event::Scalar { .. } => Self::Scalar,
            Event::SequenceStart(_) => {
                let mut items = Vec::new();
                loop {
                    let before = *at;
                    if matches!(next(at), Event::SequenceEnd) {
                        return Self::List(items);
                    }
                    *at = before;
                    items.push(Self::of(read, at));
                }
            }
            Event::MappingStart(_) => {
                let mut entries = Vec::new();
                loop {
                    match next(at) {
                        Event::MappingEnd => return Self::Map(entries),
                        Event::Scalar { text, .. } => {
                            entries.push((text.to_string(), Self::of(read, at)));
                        }
                        other => panic!("a key where {other:?} stands"),
                    }
                }
            }
            other => panic!("a node where {other:?} stands"),
        }
    }
}

/// Every path `tree` writes a key at, below `prefix`.
fn keys(tree: &Tree, prefix: &[String], out: &mut BTreeSet<Vec<String>>) {
    match tree {
        Tree::Map(entries) => {
            for (key, value) in entries {
                let mut path = prefix.to_vec();
                path.push(key.clone());
                keys(value, &path, out);
                out.insert(path);
            }
        }
        Tree::List(entries) => {
            for entry in entries {
                keys(entry, prefix, out);
            }
        }
        Tree::Scalar => {}
    }
}

/// Whether the field at `schema` -- [`ANY`] a key the file names -- is a path
/// `written`.
fn writes(written: &BTreeSet<Vec<String>>, schema: &[String]) -> bool {
    written.iter().any(|path| {
        path.len() == schema.len()
            && path
                .iter()
                .zip(schema)
                .all(|(path, schema)| schema == ANY || path == schema)
    })
}

/// A field the schema's types read that a file of a kind may not write, and
/// a file of that kind that shows it so.
struct Unwritten {
    /// The kind of file that may not write it.
    kind: Kind,
    /// The field, and every field below it.
    field: &'static str,
    /// The field the reader refuses it at: `syntax`, where it refuses it
    /// as it reads the file.
    refused: &'static str,
    /// A file of that kind that writes it: a machine's, of the machine
    /// `evidence` of the project below, [`PROJECT`]; or a project's own,
    /// what follows [`PROJECT`].
    text: &'static str,
}

/// The project the files of [`UNWRITTEN`] are machines of.
const PROJECT: &str = "\
name: evidence
domain: evidence.example.com
networks:
  - name: lan
    range: 192.168.10.0/24
    internet: outbound
machines:
  - name: evidence
    instances: one
";

/// The fields the schema's types read and a file of a kind does not write:
/// what a project's test names, in a machine's file, whose tests are its
/// own -- read into the one type a test of either file is; and a key the
/// language once had whose function left it, in any file, refused as it is
/// read with the decision that took it ([`removed`]).
const UNWRITTEN: &[Unwritten] = &[
    Unwritten {
        kind: Kind::Machine,
        field: "tests.on",
        refused: "tests.on",
        text: "tests:\n  - name: telnet-closed\n    on: evidence\n    port: tcp/23\n    from: \
               lan\n    holds: false\nnetworks:\n  - network: lan\n",
    },
    Unwritten {
        kind: Kind::Machine,
        field: "tests.by",
        refused: "tests.by",
        text: "tests:\n  - name: telnet-closed\n    by: evidence\n    port: tcp/23\n    \
               holds: false\nnetworks:\n  - network: lan\n",
    },
    Unwritten {
        kind: Kind::Machine,
        field: "postgres",
        refused: "syntax",
        text: "postgres:\n  databases:\n    - name: notes\n",
    },
    Unwritten {
        kind: Kind::Machine,
        field: "tests.postgres",
        refused: "syntax",
        text: "tests:\n  - name: notes\n    postgres: SELECT true\n",
    },
    Unwritten {
        kind: Kind::Project,
        field: "tests.postgres",
        refused: "syntax",
        text: "tests:\n  - name: notes\n    on: evidence\n    postgres: SELECT true\n",
    },
    Unwritten {
        kind: Kind::Machine,
        field: "firewall.client_groups",
        refused: "syntax",
        text: "firewall:\n  client_groups:\n    - name: printers\n",
    },
    Unwritten {
        kind: Kind::Machine,
        field: "firewall.routes.client_groups",
        refused: "syntax",
        text: "firewall:\n  routes:\n    - from: lan\n      to: wan\n      client_groups: [admins]\n",
    },
    Unwritten {
        kind: Kind::Machine,
        field: "dns.allowances.client_groups",
        refused: "syntax",
        text: "dns:\n  allowances:\n    - name: a.example.net\n      because: one\n      \
               client_groups: [printers]\n",
    },
    Unwritten {
        kind: Kind::Project,
        field: "dns.allowances.client_groups",
        refused: "syntax",
        text: "dns:\n  allowances:\n    - name: a.example.net\n      because: one\n      \
               client_groups: [printers]\n",
    },
    Unwritten {
        kind: Kind::Machine,
        field: "journal.size",
        refused: "syntax",
        text: "journal:\n  keep: 90d\n  size: 1GiB\n",
    },
    Unwritten {
        kind: Kind::Machine,
        field: "dyndns.every",
        refused: "syntax",
        text: "dyndns:\n  address_from: https://ip.example.net\n  every: 5min\n",
    },
    Unwritten {
        kind: Kind::Machine,
        field: "dns.feeds_key",
        refused: "syntax",
        text: "dns:\n  feeds_key: vault:feeds\n",
    },
    Unwritten {
        kind: Kind::Project,
        field: "use",
        refused: "syntax",
        text: "use: commercial\n",
    },
    Unwritten {
        kind: Kind::Project,
        field: "dns.threat_protection",
        refused: "syntax",
        text: "dns:\n  threat_protection: false\n",
    },
    Unwritten {
        kind: Kind::Project,
        field: "firewall",
        refused: "syntax",
        text: "firewall:\n  threat_protection: false\n",
    },
    Unwritten {
        kind: Kind::Project,
        field: "database_clusters.postgresql",
        refused: "syntax",
        text: "database_clusters:\n  - name: notes-db\n    memory: 1GiB\n    postgresql: 18\n    \
               databases:\n      - name: notes\n",
    },
];

/// Whether `field` is a key of [`UNWRITTEN`] the language once had and
/// whose function left it: refused as the file is read, whatever is written
/// there, in words of its own.
fn removed(field: &[String]) -> bool {
    let field = field.join(".");
    UNWRITTEN
        .iter()
        .any(|unwritten| unwritten.refused == "syntax" && unwritten.field == field)
}

/// Whether `field` is `unwritten` or a field below it.
fn within(field: &[String], unwritten: &str) -> bool {
    let unwritten: Vec<&str> = unwritten.split('.').collect();
    field.len() >= unwritten.len() && field.iter().zip(&unwritten).all(|(a, b)| a == b)
}

/// Whether a file of `kind` may not write `field`.
fn unwritten(kind: Kind, field: &[String]) -> bool {
    UNWRITTEN
        .iter()
        .any(|unwritten| unwritten.kind == kind && within(field, unwritten.field))
}

/// How the reader says `text`, a file of `kind`: its refusal, or nothing.
fn said(kind: Kind, text: &str) -> Result<(), Error> {
    if kind == Kind::Project {
        return project::read(project::FILE, &format!("{PROJECT}{text}")).map(drop);
    }
    // Every choice the evidence leaves out written as recommended, so that
    // what refuses it is the field it shows.
    atomos_config::recommended::assembled(
        project::FILE,
        PROJECT,
        &[("evidence", "evidence.atomos.yaml", text)],
    )
    .map(drop)
}

/// The fields of the schema of `kind` the reference does not write, nor
/// shows refused in a file of that kind.
fn missing(kind: Kind) -> Vec<String> {
    let machines = reference(Kind::Machine);
    let written = reference(kind);
    every_field(kind)
        .iter()
        .filter(|field| !unwritten(kind, field))
        .filter(|field| !writes(&written, field))
        // A field of a machine's own block in the project's file: written,
        // where a machine's file writes it.
        .filter(|field| {
            !(kind == Kind::Project
                && A_MACHINE_S_OWN.iter().any(|own| within(field, own))
                && writes(&machines, field))
        })
        .map(|field| field.join("."))
        .collect()
}

#[test]
fn the_reference_writes_every_field_the_schema_reads() {
    let machine = every_field(Kind::Machine);
    let project = every_field(Kind::Project);
    // The walk reaches every block: a block it could not open would read as
    // a field with nothing below it, and pass.
    for (schema, deep) in [
        (&machine, "pools.datasets.path"),
        (&machine, "firewall.routes.download"),
        (&machine, "networks.pppoe.authentication"),
        (&machine, "variables.working_directory"),
        (&project, "networks.wireguard.peers.tunnel"),
        (&project, "recovery.used.acknowledged.because"),
        (&project, "variables.parse"),
    ] {
        let deep: Vec<String> = deep.split('.').map(str::to_owned).collect();
        assert!(schema.contains(&deep), "the walk reaches {deep:?}");
    }
    // The fields the project's file and a machine's read alike are one type's.
    for own in A_MACHINE_S_OWN {
        let below = |schema: &BTreeSet<Vec<String>>| -> BTreeSet<Vec<String>> {
            schema
                .iter()
                .filter(|field| within(field, own))
                .cloned()
                .collect()
        };
        assert_eq!(below(&machine), below(&project), "{own} is one type");
    }
    for kind in [Kind::Machine, Kind::Project] {
        let missing = missing(kind);
        assert!(
            missing.is_empty(),
            "fields of the schema docs/schema/reference/ does not write in a {kind:?} file -- \
             write each, with a comment saying what it means and its default:\n{}",
            missing.join("\n")
        );
    }
}

#[test]
fn the_reference_writes_nothing_a_file_may_not() {
    for kind in [Kind::Machine, Kind::Project] {
        let wrong: Vec<String> = reference(kind)
            .iter()
            .filter(|path| unwritten(kind, path))
            .map(|path| path.join("."))
            .collect();
        assert!(wrong.is_empty(), "{kind:?}: {}", wrong.join("\n"));
    }
}

#[test]
fn every_field_no_file_writes_is_one_the_schema_reads_and_the_reader_refuses() {
    for unwritten in UNWRITTEN {
        assert!(
            every_field(unwritten.kind)
                .iter()
                .any(|field| within(field, unwritten.field)),
            "{} is no field of a {:?} file any more: take it out of UNWRITTEN",
            unwritten.field,
            unwritten.kind
        );
        match said(unwritten.kind, unwritten.text) {
            Err(error) => {
                let words = atomos_error::said(&error);
                assert_eq!(refused_at(&error), unwritten.refused, "{words}");
                // A removed key is refused for itself, with the decision that
                // took it: not for another key of its text read first.
                if unwritten.refused == "syntax" {
                    let key = unwritten.field.rsplit('.').next().unwrap_or_default();
                    let removal = atomos_config::schema::removed::REMOVALS
                        .iter()
                        .find(|removal| removal.key == key)
                        .unwrap_or_else(|| panic!("{key} is no removal"));
                    let opening: String = removal.why.chars().take(40).collect();
                    assert!(words.contains(&opening), "{}: {words}", unwritten.field);
                }
            }
            Ok(()) => panic!("{}: read, not refused", unwritten.field),
        }
    }
}

#[test]
fn a_machine_s_field_the_project_s_file_writes_is_missing_still() {
    // The two kinds apart: `tests.on`, the machine a project's test is of,
    // is read into the type a machine's test is too -- written in the
    // project's file, it does not stand for the machine's.
    let machine = every_field(Kind::Machine);
    let name: Vec<String> = vec!["tests".to_owned(), "on".to_owned()];
    assert!(machine.contains(&name));
    assert!(writes(&reference(Kind::Project), &name));
    assert!(!writes(&reference(Kind::Machine), &name));
    assert!(unwritten(Kind::Machine, &name));
    assert!(!unwritten(Kind::Project, &name));
}

#[test]
fn the_reference_s_administrators_keys_are_not_near_their_day() {
    // The keys `make-administrators.sh` wrote are good for a year (Q-389):
    // read as every command reads the project, today, they are reminded of
    // a month before their day and refused past it. Fails as the reminders
    // start, so the script is run again before `atomos validate` refuses the
    // reference.
    let file = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(REFERENCE)
        .join(project::FILE);
    let text = std::fs::read_to_string(&file).expect("readable");
    let read = common::variables::project(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(REFERENCE)
            .as_path(),
        project::FILE,
        &text,
    )
    .expect("the reference reads")
    .project;
    let today = atomos_vault::administrator::Day::of(std::time::SystemTime::now());
    let reminded = atomos_config::schema::administrators::reminders(
        project::FILE,
        &read.administrators,
        today,
        None,
    );
    assert!(
        reminded.as_ref().is_ok_and(Vec::is_empty),
        "the reference's administrators' keys near or past their day: run \
         docs/schema/reference/make-administrators.sh again -- {reminded:?}"
    );
}

#[test]
fn every_machine_of_the_reference_takes_a_version_from_its_owners_alone() {
    // Decision 0096: publishing is `full`'s. What each machine is told of
    // its updates -- whose signature it takes a version under, whose
    // certificate its receiver admits (decision 0098) -- names ada and bert,
    // who hold `full`, and neither carl (`rollout`) nor dora (`diagnostics`,
    // `lock`), though the project admits both.
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join(REFERENCE);
    let text = std::fs::read_to_string(directory.join(project::FILE)).expect("readable");
    let resolved =
        common::variables::project(&directory, project::FILE, &text).expect("the reference reads");
    let read = &resolved.project;
    let machines = read
        .machines
        .iter()
        .map(|entry| {
            let source = std::fs::read_to_string(directory.join(entry.file())).expect("readable");
            let machine = common::variables::machine(&directory, &entry.file(), &source, &resolved)
                .expect("the machine reads");
            (entry, entry.file(), machine)
        })
        .collect();
    let assembled = project::assemble_every(read, project::FILE, machines).expect("assembled");
    assert!(!assembled.is_empty());
    for (entry, _, config) in &assembled {
        let published = config.published.as_ref().expect("told of its updates");
        let names: Vec<&str> = published
            .administrators
            .iter()
            .map(|administrator| administrator.name.as_str())
            .collect();
        assert_eq!(names, ["ada", "bert"], "{}", entry.name.value);
        assert_eq!(
            published.at.line,
            administrators_line(&text),
            "{}",
            entry.name.value
        );
    }
}

/// The line, from one, of the reference's first administrator's name.
fn administrators_line(text: &str) -> u64 {
    let index = text
        .lines()
        .position(|line| line == "  - name: ada")
        .expect("ada is listed");
    u64::try_from(index + 1).expect("a line")
}

#[test]
fn a_cosigner_is_competent_where_the_reference_grants_the_right_used_or_full() {
    // The velocity brake's question of rights (decisions 0096, 0097), asked
    // of the reference's administrators: ada and bert hold `full`, carl
    // `rollout` on the gateway, dora `diagnostics` everywhere and `lock` at
    // berlin -- where the gateway and the desk are, and the branch is not.
    use atomos_vault::administrator::rights::Right;
    let file = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(REFERENCE)
        .join(project::FILE);
    let text = std::fs::read_to_string(&file).expect("readable");
    let mut read = common::variables::project(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(REFERENCE)
            .as_path(),
        project::FILE,
        &text,
    )
    .expect("the reference reads")
    .project;
    let cosigns =
        |read: &Project, name, used, machine| read.cosigns(project::FILE, name, used, machine);
    for owner in ["ada", "bert"] {
        for right in Right::ALL {
            assert!(cosigns(&read, owner, right, "branch"), "{owner} {right}");
        }
    }
    assert!(cosigns(&read, "carl", Right::Rollout, "gateway"));
    assert!(!cosigns(&read, "carl", Right::Rollout, "branch"));
    assert!(!cosigns(&read, "carl", Right::Full, "gateway"));
    assert!(!cosigns(&read, "carl", Right::Lock, "gateway"));
    assert!(cosigns(&read, "dora", Right::Diagnostics, "branch"));
    assert!(cosigns(&read, "dora", Right::Lock, "desk"));
    assert!(!cosigns(&read, "dora", Right::Lock, "branch"));
    assert!(!cosigns(&read, "dora", Right::Rollout, "desk"));
    // Nobody the list names, and no machine the project has, co-sign nothing.
    assert!(!cosigns(&read, "erin", Right::Diagnostics, "gateway"));
    assert!(!cosigns(&read, "ada", Right::Diagnostics, "printer"));
    // Nor one asking to be admitted, whose rights no admission granted.
    let carl = read
        .administrators
        .iter_mut()
        .find(|entry| entry.name.value == "carl")
        .expect("carl");
    carl.admitted = None;
    assert!(!cosigns(&read, "carl", Right::Rollout, "gateway"));
    // Nor a list the project's check would refuse: a right the catalogue
    // lacks is nobody's.
    let dora = read
        .administrators
        .iter_mut()
        .find(|entry| entry.name.value == "dora")
        .expect("dora");
    dora.rights[0].right.value = "everything".to_owned();
    assert!(!cosigns(&read, "dora", Right::Diagnostics, "branch"));
}

#[test]
fn the_walk_finds_a_field_added_to_a_block() {
    // A block of the walk's own, read as the schema's are: its fields, a
    // list of blocks, a variable's map and a value of its own reader each
    // found as the schema's are.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    #[expect(dead_code, reason = "read by the walk, never by a test")]
    struct Inner {
        deep: Option<atomos_yaml::Spanned<String>>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    #[expect(dead_code, reason = "read by the walk, never by a test")]
    struct Outer {
        #[serde(rename = "renamed")]
        plain: u8,
        inner: Option<atomos_yaml::Spanned<Inner>>,
        list: Vec<Inner>,
        named: std::collections::BTreeMap<String, Inner>,
        #[serde(skip)]
        skipped: u8,
    }
    let (fields, named) = schema::<Outer>();
    let fields: Vec<String> = fields.iter().map(|field| field.join(".")).collect();
    assert_eq!(
        fields,
        [
            "inner",
            "inner.deep",
            "list",
            "list.deep",
            "named",
            "named.*.deep",
            "renamed"
        ]
    );
    assert_eq!(named, BTreeSet::from([vec!["named".to_owned()]]));
}

#[test]
fn the_walk_finds_what_a_variant_carries() {
    // A choice whose variants carry a block, a value or a list is written
    // `boot: {uefi: {secure: true}}`: each variant that carries something is
    // a field, and what it carries is found below it. One that carries
    // nothing is a value, as a choice of words is.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    #[expect(dead_code, reason = "read by the walk, never by a test")]
    struct Secure {
        secure: bool,
    }
    // A struct variant refuses a key it does not know as a block does, or
    // is found as a map of the file's own.
    #[derive(Deserialize)]
    #[serde(rename_all = "snake_case", deny_unknown_fields)]
    #[expect(dead_code, reason = "read by the walk, never by a test")]
    enum Boot {
        Bios,
        Uefi(Secure),
        Legacy { slot: u8 },
        Disk(u8),
        Order(Vec<Secure>),
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum Role {
        Provider,
        Consumer,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    #[expect(dead_code, reason = "read by the walk, never by a test")]
    struct Machine {
        boot: Boot,
        role: Option<atomos_yaml::Spanned<Role>>,
    }
    let (fields, named) = schema::<Machine>();
    assert_eq!(named, BTreeSet::new());
    let fields: Vec<String> = fields.iter().map(|field| field.join(".")).collect();
    assert_eq!(
        fields,
        [
            "boot",
            "boot.disk",
            "boot.legacy",
            "boot.legacy.slot",
            "boot.order",
            "boot.order.secure",
            "boot.uefi",
            "boot.uefi.secure",
            "role"
        ]
    );
}

#[test]
#[should_panic(expected = "refuses a key without naming the fields it reads")]
fn a_reader_that_hides_its_fields_fails_the_walk() {
    // A block read by hand that refuses an unknown key as any error, not as
    // one that names the fields it reads: the walk cannot tell them, and
    // says so rather than pass the block as a value.
    struct Hidden;
    impl<'de> Deserialize<'de> for Hidden {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct Read;
            impl<'de> de::Visitor<'de> for Read {
                type Value = Hidden;
                fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    formatter.write_str("a block")
                }
                fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Hidden, A::Error> {
                    let key: Option<String> = map.next_key()?;
                    Err(de::Error::custom(format!("{key:?} is not read here")))
                }
            }
            deserializer.deserialize_map(Read)
        }
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    #[expect(dead_code, reason = "read by the walk, never by a test")]
    struct Holds {
        hidden: Hidden,
    }
    let _ = schema::<Holds>();
}

#[test]
fn a_block_that_takes_any_key_is_found_as_one() {
    // Without `deny_unknown_fields` a block reads a key it does not know,
    // and the walk could not tell its fields: it finds a map of the file's
    // own, which `every_field` refuses anywhere but the variables.
    #[derive(Deserialize)]
    #[expect(dead_code, reason = "read by the walk, never by a test")]
    struct Open {
        field: u8,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    #[expect(dead_code, reason = "read by the walk, never by a test")]
    struct Holds {
        open: Open,
    }
    let (_, named) = schema::<Holds>();
    assert_eq!(named, BTreeSet::from([vec!["open".to_owned()]]));
}
