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
//! may not write -- a former spelling (Q-331), what is the project's in a
//! machine's file -- are each shown to be translated or refused, by a file of
//! that kind that writes it.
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
use atomos_config::project::{self, Attachment, Project};
use atomos_config::schema::Config;
use serde::de::{self, DeserializeOwned, DeserializeSeed, IntoDeserializer, MapAccess, SeqAccess};
use serde::{Deserialize, Deserializer};

use common::refusals::refused_at;

/// The reference, from this crate's directory: a path ci/affected.py reads,
/// so that a change to it runs this test again (M0.27).
const REFERENCE: &str = "../../docs/schema/reference";

/// The step from a list to its entries, which a file's path does not write:
/// `storage.pools.name` is the name of every pool.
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

    fn deserialize_struct<V: de::Visitor<'de>>(
        self,
        _: &'static str,
        _: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Halt> {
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

/// Every field a file of type `T` reads, by its path, `storage.pools.name`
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
            // this test.
            None => assert!(
                !shown.worded,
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
        Kind::Machine => schema::<Config<Attachment>>(),
        Kind::Project => schema::<Project>(),
    };
    // The one map whose keys the operator names is the variables'. Another
    // would be a block that takes any key -- every block refuses a key it
    // does not know -- or one this walk does not know to look under.
    assert_eq!(named, BTreeSet::from([vec!["variables".to_owned()]]));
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
        let tree: Tree = serde_saphyr::from_str(&text).unwrap_or_else(|error| {
            panic!(
                "{} does not read: {}",
                file.display(),
                atomos_journal::said(&error)
            )
        });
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

/// A key of a file, as text.
struct Key(String);

impl<'de> Deserialize<'de> for Key {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Text;
        impl de::Visitor<'_> for Text {
            type Value = Key;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a key")
            }
            fn visit_str<E: de::Error>(self, key: &str) -> Result<Key, E> {
                Ok(Key(key.to_owned()))
            }
            fn visit_u64<E: de::Error>(self, key: u64) -> Result<Key, E> {
                Ok(Key(key.to_string()))
            }
            fn visit_i64<E: de::Error>(self, key: i64) -> Result<Key, E> {
                Ok(Key(key.to_string()))
            }
            fn visit_bool<E: de::Error>(self, key: bool) -> Result<Key, E> {
                Ok(Key(key.to_string()))
            }
        }
        // As text, as a field's name is read: `on` is a key, where a value
        // the parser reads as it pleases could be a yes.
        deserializer.deserialize_string(Text)
    }
}

impl<'de> Deserialize<'de> for Tree {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Read;
        impl<'de> de::Visitor<'de> for Read {
            type Value = Tree;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("YAML")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Tree, A::Error> {
                let mut entries = Vec::new();
                while let Some((Key(key), value)) = map.next_entry::<Key, Tree>()? {
                    entries.push((key, value));
                }
                Ok(Tree::Map(entries))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<Tree, A::Error> {
                let mut entries = Vec::new();
                while let Some(entry) = list.next_element::<Tree>()? {
                    entries.push(entry);
                }
                Ok(Tree::List(entries))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Tree, E> {
                Ok(Tree::Scalar)
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Tree, E> {
                Ok(Tree::Scalar)
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Tree, E> {
                Ok(Tree::Scalar)
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Tree, E> {
                Ok(Tree::Scalar)
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<Tree, E> {
                Ok(Tree::Scalar)
            }
            fn visit_unit<E: de::Error>(self) -> Result<Tree, E> {
                Ok(Tree::Scalar)
            }
        }
        deserializer.deserialize_any(Read)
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
    /// What the reader says it as: refused at, or translated as.
    said: Said,
    /// A file of that kind that writes it: a machine's, of the machine
    /// `evidence` of the project below, [`PROJECT`]; or a project's own.
    text: &'static str,
}

/// How the reader says a field no file may write.
enum Said {
    /// Refused, at this field: what is the project's, in a machine's file.
    Refused(&'static str),
    /// Read as its successor, and said as `former-spelling` (Q-331), as this
    /// field.
    Translated(&'static str),
}

/// The project the files of [`UNWRITTEN`] are machines of.
const PROJECT: &str = "\
name: evidence
domain: evidence.example.com
sites:
  - name: here
    timezone: UTC
networks:
  - name: lan
    range: 192.168.10.0/24
    vlan: 10
  - name: uplink
    internet: exposed
backups:
  - name: offsite
    to: sftp://backup@backup.example.net/srv
    host_key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq454yWBdwLWbieU1ebz9/cu7/QEXn9OIeZJ
machines:
  - name: evidence
    instances: one
";

/// The fields the schema's types read and a file of a kind does not write:
/// the project's in a machine's file -- read into the type every machine is
/// assembled as -- and the former spellings, each in the rulebook's table
/// (docs/schema/rules.md#former-spellings), in each kind of file that reads
/// it.
const UNWRITTEN: &[Unwritten] = &[
    Unwritten {
        kind: Kind::Machine,
        field: "wireguard",
        said: Said::Refused("wireguard"),
        text: "wireguard:\n  - network: lan\n    peers:\n      - name: phone\n        address: \
               192.168.10.9\n        key: generate\n",
    },
    Unwritten {
        kind: Kind::Machine,
        field: "name",
        said: Said::Refused("name"),
        text: "name: elsewhere\n",
    },
    Unwritten {
        kind: Kind::Machine,
        field: "domain",
        said: Said::Refused("domain"),
        text: "domain: elsewhere.example.com\n",
    },
    Unwritten {
        kind: Kind::Machine,
        field: "system.hostname",
        said: Said::Refused("system.hostname"),
        text: "system:\n  hostname: elsewhere\n",
    },
    Unwritten {
        kind: Kind::Machine,
        field: "system.timezone",
        said: Said::Refused("system.timezone"),
        text: "system:\n  timezone: Europe/Berlin\n",
    },
    Unwritten {
        kind: Kind::Machine,
        field: "system.country",
        said: Said::Refused("system.country"),
        text: "system:\n  country: DE\n",
    },
    Unwritten {
        kind: Kind::Machine,
        field: "backup.host_key",
        said: Said::Refused("backup.host_key"),
        text: "storage:\n  pools:\n    - name: data\n      disks: 2\nvault:\n  unlock: \
               passphrase\nbackup:\n  to: offsite\n  host_key: ssh-ed25519 \
               AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq454yWBdwLWbieU1ebz9/cu7/QEXn9OIeZJ\n  key: \
               vault:backup-key\n  repository: vault:backup-repository\n",
    },
    Unwritten {
        kind: Kind::Machine,
        field: "tests.on",
        said: Said::Refused("tests.on"),
        text: "tests:\n  - name: telnet-closed\n    on: evidence\n    port: tcp/23\n    from: \
               lan\n    holds: false\nnetworks:\n  - network: lan\n    role: consumer\n    \
               address: dhcp\n",
    },
    Unwritten {
        kind: Kind::Machine,
        field: "tests.machine",
        said: Said::Refused("tests.machine"),
        text: "tests:\n  - name: telnet-closed\n    machine: evidence\n    port: tcp/23\n    \
               holds: false\nnetworks:\n  - network: lan\n    role: consumer\n    address: dhcp\n",
    },
    Unwritten {
        kind: Kind::Machine,
        field: "networks.name",
        said: Said::Translated("networks.name"),
        text: "networks:\n  - name: lan\n    role: consumer\n    address: dhcp\n",
    },
    Unwritten {
        kind: Kind::Machine,
        field: "dyndns.protocol",
        said: Said::Translated("dyndns.protocol"),
        text: "networks:\n  - network: uplink\n    role: consumer\n    address: dhcp\nvault:\n  \
               unlock: passphrase\ndyndns:\n  protocol: dyndns2\n  server: \
               https://dyndns.example.net/nic/update\n  username: evidence\n  password: \
               vault:dyndns\n",
    },
    Unwritten {
        kind: Kind::Machine,
        field: "dyndns.server",
        said: Said::Translated("dyndns.protocol"),
        text: "networks:\n  - network: uplink\n    role: consumer\n    address: dhcp\nvault:\n  \
               unlock: passphrase\ndyndns:\n  protocol: rfc2136\n  server: ns1.example.net\n  \
               key_name: evidence\n  key: vault:tsig\n",
    },
    Unwritten {
        kind: Kind::Machine,
        field: "storage.pools.enforce_integrity",
        said: Said::Translated("storage.pools.enforce_integrity"),
        text: "storage:\n  pools:\n    - name: data\n      disks: 2\n      enforce_integrity: \
               true\n      subvolumes:\n        - name: srv\n          path: /srv\n",
    },
    Unwritten {
        kind: Kind::Machine,
        field: "storage.pools.subvolumes.mount",
        said: Said::Translated("storage.pools.subvolumes.mount"),
        text: "storage:\n  pools:\n    - name: data\n      disks: 2\n      subvolumes:\n        \
               - name: srv\n          mount: /srv\n",
    },
    Unwritten {
        kind: Kind::Machine,
        field: "ssh.users.name",
        said: Said::Translated("ssh.users.name"),
        text: "users:\n  - name: ada\nssh:\n  reachable_from: [lan]\n  users:\n    - name: ada\n      \
               keys: [generate]\nnetworks:\n  - network: lan\n    role: consumer\n    address: \
               dhcp\n",
    },
    Unwritten {
        kind: Kind::Machine,
        field: "postgres.clients.databases.name",
        said: Said::Translated("postgres.clients.databases.name"),
        text: "postgres:\n  databases:\n    - name: notes\n  clients:\n    - name: reporting\n      \
               reachable_from: [lan]\n      databases:\n        - name: notes\nnetworks:\n  - \
               network: lan\n    role: consumer\n    address: dhcp\nvault:\n  unlock: passphrase\n",
    },
    Unwritten {
        kind: Kind::Machine,
        field: "tests.not",
        said: Said::Translated("tests.not"),
        text: "tests:\n  - name: no-telnet\n    file: /usr/sbin/telnetd\n    not: true\n",
    },
    Unwritten {
        kind: Kind::Project,
        field: "tests.not",
        said: Said::Translated("tests.not"),
        text: "name: evidence\nsites:\n  - name: here\n    timezone: UTC\nmachines:\n  - name: \
               evidence\n    instances: one\ntests:\n  - name: no-telnet\n    on: evidence\n    \
               file: /usr/sbin/telnetd\n    not: true\n",
    },
    Unwritten {
        kind: Kind::Project,
        field: "networks.public",
        said: Said::Translated("networks.public"),
        text: "name: evidence\nsites:\n  - name: here\n    timezone: UTC\nnetworks:\n  - name: \
               uplink\n    public: true\nmachines:\n  - name: evidence\n    instances: one\n",
    },
    Unwritten {
        kind: Kind::Project,
        field: "networks.wlan",
        said: Said::Translated("networks.wlan"),
        text: "name: evidence\nsites:\n  - name: here\n    timezone: UTC\nnetworks:\n  - name: \
               floor\n    wlan:\n      ssid: Floor\n      passphrase: vault:floor\nmachines:\n  - \
               name: evidence\n    instances: one\n",
    },
];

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

/// How the reader says `text`, a file of `kind`: the fields it translated,
/// or its refusal.
fn said(kind: Kind, text: &str) -> Result<Vec<&'static str>, Error> {
    if kind == Kind::Project {
        return project::read(project::FILE, text)
            .map(|read| read.translated.iter().map(|said| said.field).collect());
    }
    let read = project::read(project::FILE, PROJECT)?;
    let entry = &read.machines[0];
    let machine = project::machine("evidence.atomos.yaml", text, entry)?;
    let translated = machine.translated.iter().map(|said| said.field).collect();
    project::assemble(&read, project::FILE, entry, machine, "evidence.atomos.yaml")?;
    Ok(translated)
}

/// The fields of the schema of `kind` the reference does not write, nor
/// shows refused or translated in a file of that kind.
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
        (&machine, "postgres.clients.databases.access"),
        (&machine, "firewall.groups.connections.new"),
        (&machine, "networks.pppoe.authentication"),
        (&machine, "variables.*.working_directory"),
        (&project, "networks.wireguard.peers.tunnel"),
        (&project, "recovery.used.acknowledged.because"),
        (&project, "variables.*.parse"),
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
fn every_field_no_file_writes_is_one_the_schema_reads_and_the_reader_refuses_or_translates() {
    for unwritten in UNWRITTEN {
        assert!(
            every_field(unwritten.kind)
                .iter()
                .any(|field| within(field, unwritten.field)),
            "{} is no field of a {:?} file any more: take it out of UNWRITTEN",
            unwritten.field,
            unwritten.kind
        );
        match (&unwritten.said, said(unwritten.kind, unwritten.text)) {
            (Said::Refused(at), Err(error)) => {
                assert_eq!(refused_at(&error), *at, "{}", atomos_journal::said(&error));
            }
            (Said::Translated(as_), Ok(translated)) => assert!(
                translated.contains(as_),
                "{}: translated {translated:?}",
                unwritten.field
            ),
            (Said::Refused(at), Ok(translated)) => {
                panic!(
                    "{}: read, translating {translated:?}, not refused at {at}",
                    unwritten.field
                )
            }
            (Said::Translated(as_), Err(error)) => {
                panic!(
                    "{}: refused, not translated as {as_}: {}",
                    unwritten.field,
                    atomos_journal::said(&error)
                )
            }
        }
    }
}

#[test]
fn a_machine_s_field_the_project_s_file_writes_is_missing_still() {
    // The two kinds apart: `networks.name`, the project's network's own name,
    // is a machine's former spelling of `network` -- written in the project's
    // file, it does not stand for the machine's.
    let machine = every_field(Kind::Machine);
    let name: Vec<String> = vec!["networks".to_owned(), "name".to_owned()];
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
    let read = project::read(project::FILE, &text).expect("the reference reads");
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
fn the_walk_finds_a_field_added_to_a_block() {
    // A block of the walk's own, read as the schema's are: its fields, a
    // list of blocks, a variable's map and a value of its own reader each
    // found as the schema's are.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    #[expect(dead_code, reason = "read by the walk, never by a test")]
    struct Inner {
        deep: Option<atomos_config::Spanned<String>>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    #[expect(dead_code, reason = "read by the walk, never by a test")]
    struct Outer {
        #[serde(rename = "renamed")]
        plain: u8,
        inner: Option<atomos_config::Spanned<Inner>>,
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
        role: Option<atomos_config::Spanned<Role>>,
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
