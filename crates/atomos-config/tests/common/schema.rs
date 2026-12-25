// SPDX-License-Identifier: Apache-2.0

//! The schema's fields, walked from its types as the reader reads a file:
//! through serde, never from a list kept by hand or from the source's text.
//! A machine's file is walked as the type every machine's file is read as,
//! the project's as the project's; each field found with the block that
//! reads it, by the name serde gives that block's type.
//!
//! Whether a file must write a field is what serde's derive does where it
//! is absent: a field with a default of serde's, or of an `Option`, may be
//! left out; any other is required. The derive says so only in its source,
//! so that is read with syn, for the blocks under `src/schema` and
//! `src/project` -- the one reading of the source here, and it names no
//! field the walk did not find.
//!
//! What the reference (`reference.rs`), the documentation's mentions, the
//! rules' words, the field table and the expectations' claims are each held
//! to (`schema_fields.rs`, `field_kinds.rs`).

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use atomos_config::project::{MachineFile, Project};
use serde::Deserializer;
use serde::de::{self, DeserializeOwned, DeserializeSeed, IntoDeserializer, MapAccess, SeqAccess};

/// The step from a list to its entries, which a file's path does not write:
/// `pools.name` is the name of every pool.
pub(crate) const ELEMENT: &str = "[]";

/// The step from a map whose keys the operator names -- a variable -- to
/// its entries, which stands for any such key.
pub(crate) const ANY: &str = "*";

/// The key the walk hands a block to learn which fields it reads: one no
/// block has, as no field is written with a hyphen.
const PROBE: &str = "reference-probe";

/// What the walk found at the place it was sent to.
#[derive(Debug, Clone, Copy)]
enum Found {
    /// A block, and the fields its type reads: by its type's name where
    /// serde's derive -- or a reader that calls a struct's -- read it.
    Fields(Option<&'static str>, &'static [&'static str]),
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
    /// Whether the place is a field a secret is referred to in: a reader
    /// there asked for the vault reference's newtype
    /// (`atomos_config::diagnostic::VAULT_REF`).
    static SECRET: Cell<bool> = const { Cell::new(false) };
    /// Whether a reader refused what it was handed in words of its own,
    /// rather than as serde says a field, a variant or a type it does not
    /// read.
    static WORDED: Cell<bool> = const { Cell::new(false) };
    /// The name of the block last entered as a struct, where nothing was
    /// entered as a map since: the type that reads the place's fields.
    static BLOCK: Cell<Option<&'static str>> = const { Cell::new(None) };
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
        FOUND.set(Some(Found::Fields(BLOCK.get(), expected)));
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
        BLOCK.set(None);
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
        BLOCK.set(Some(name));
        self.map(visitor)
    }

    fn deserialize_map<V: de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Halt> {
        BLOCK.set(None);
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

    /// Where a value was written -- `Spanned` -- wraps the same place; a
    /// vault reference says, at the place itself, that a secret is referred
    /// to there.
    fn deserialize_newtype_struct<V: de::Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Halt> {
        if self.rest.is_empty() && name == atomos_config::diagnostic::VAULT_REF {
            SECRET.set(true);
        }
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
    /// Whether a secret is referred to there.
    secret: bool,
    /// Whether a reader refused in words of its own.
    worded: bool,
}

/// What a file of type `T` reads at `place`, the steps to it from the top.
fn seen<T: DeserializeOwned>(place: &[String], offer: Offer) -> Seen {
    FOUND.set(None);
    BARE.set(false);
    SECRET.set(false);
    WORDED.set(false);
    BLOCK.set(None);
    let read = T::deserialize(Walker { rest: place, offer });
    assert!(
        read.is_err(),
        "a read the walk sent to {place:?} ended, and every one ends halted"
    );
    Seen {
        found: FOUND.take(),
        bare: BARE.take(),
        secret: SECRET.take(),
        worded: WORDED.take(),
    }
}

/// What the walk of a type found.
#[derive(Debug, Default)]
pub(crate) struct Walk {
    /// Every field the type reads, by its path, `pools.name` as
    /// `["storage", "pools", "name"]`, a key the file names as [`ANY`], a
    /// variant that carries something as a field of its own; each with the
    /// name of the block whose type reads it, none for a variant.
    pub(crate) fields: BTreeMap<Vec<String>, Option<&'static str>>,
    /// The places of the maps whose keys the file names.
    pub(crate) named: BTreeSet<Vec<String>>,
    /// The fields a secret is referred to in, by their paths as `fields`
    /// has them.
    pub(crate) secrets: BTreeSet<Vec<String>>,
}

impl Walk {
    /// Every field's path, as `fields` has them.
    pub(crate) fn paths(&self) -> BTreeSet<Vec<String>> {
        self.fields.keys().cloned().collect()
    }

    /// The names of the blocks that read a field.
    pub(crate) fn blocks(&self) -> BTreeSet<&'static str> {
        self.fields.values().flatten().copied().collect()
    }
}

/// What a file of type `T` reads: its fields and its named maps.
pub(crate) fn schema<T: DeserializeOwned>() -> Walk {
    let mut walk = Walk::default();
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
        if shown.secret {
            walk.secrets.insert(written(&place));
        }
        // A variant is written as its name, and is a field where something
        // is written below it; one that carries nothing is a value.
        if variant && !shown.bare {
            walk.fields.entry(written(&place)).or_insert(None);
        }
        match shown.found {
            Some(Found::Fields(block, read)) => {
                for field in read {
                    walk.fields.insert(written(&deeper(field)), block);
                    places.push((deeper(field), false));
                }
            }
            // A value that is any value YAML holds -- a variable's -- is a
            // map of the file's own below one: no field is under it.
            Some(Found::Entries) if !place.iter().any(|step| step == ANY) => {
                walk.named.insert(written(&place));
                places.push((deeper(ANY), false));
            }
            Some(Found::Element) => places.push((deeper(ELEMENT), false)),
            Some(Found::Variants(variants)) => {
                places.extend(variants.iter().map(|variant| (deeper(variant), true)));
            }
            // A reader that refused what it was handed in words of its own
            // may be a block that hides its fields from the walk -- but a
            // removed key, which refuses whatever is written there, naming
            // the decision that took it.
            None => assert!(
                !shown.worded || removed(&written(&place)),
                "a reader at {place:?} refuses a key without naming the fields it reads: \
                 refuse it with serde's `unknown_field`, as `deny_unknown_fields` does"
            ),
            Some(Found::Entries) => {}
        }
    }
    walk
}

/// Whether `place` is where a file writes a key the language once had and
/// whose function left it, in either file (`atomos_config::schema::removed`).
fn removed(place: &[String]) -> bool {
    let path = place.join(".");
    atomos_config::schema::removed::REMOVALS
        .iter()
        .any(|removal| removal.paths.iter().any(|(_, at)| *at == path))
}

/// A place as a file writes its path: a list's entries are where the list is.
pub(crate) fn written(place: &[String]) -> Vec<String> {
    place
        .iter()
        .filter(|step| *step != ELEMENT)
        .cloned()
        .collect()
}

/// Which kind of file a field is written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Kind {
    /// A machine's, `<name>.atomos.yaml`, read as the type every machine's
    /// file is read as: its networks what the machine has on the project's.
    Machine,
    /// The project's, `atomos.project.yaml`.
    Project,
}

impl Kind {
    /// Both, the machine's first.
    pub(crate) const BOTH: [Self; 2] = [Self::Machine, Self::Project];

    /// The file's section of `docs/schema/fields.md`, as its rows name it.
    pub(crate) fn section(self) -> &'static str {
        match self {
            Self::Machine => "machine",
            Self::Project => "project",
        }
    }
}

/// The walk of a file of `kind`.
pub(crate) fn walked(kind: Kind) -> Walk {
    let walk = match kind {
        Kind::Machine => schema::<MachineFile>(),
        Kind::Project => schema::<Project>(),
    };
    // The one value of any shape is a variable's `value`, which is data
    // (decision 0282, rule S1): no map is keyed by what the operator names.
    // Another would be a block that takes any key -- every block refuses a
    // key it does not know -- or one this walk does not know to look under.
    assert_eq!(
        walk.named,
        BTreeSet::from([vec!["variables".to_owned(), "value".to_owned()]])
    );
    walk
}

/// Every field the schema reads in a file of `kind`, by the paths it writes
/// them under: `networks.role` a machine's, `networks.range` the project's.
pub(crate) fn every_field(kind: Kind) -> BTreeSet<Vec<String>> {
    walked(kind).paths()
}

/// A field as the documentation, the field table and the expectations
/// name it: its path's steps joined by dots, a key the file names left out
/// -- `variables.command`, the command of every variable.
pub(crate) fn dotted(path: &[String]) -> String {
    path.iter()
        .filter(|step| *step != ANY)
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(".")
}

/// A field a file of a kind writes, and whether it must write it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Field {
    /// Its path, [`dotted`].
    pub(crate) path: String,
    /// Whether the file must write it, wherever the block it is in is.
    pub(crate) required: bool,
}

/// The directories of this crate's sources that hold the blocks serde fills
/// in: the schema's and the project's.
pub(crate) fn block_sources() -> [PathBuf; 2] {
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    [here.join("src/schema"), here.join("src/project")]
}

/// Every field of a file of `kind`, in the order of their paths, with
/// whether it is required: by `blocks`, the blocks serde fills in as their
/// source declares them ([`blocks`]). A variant is never required: it is
/// one of a choice.
///
/// # Errors
///
/// A field the walk found read by a block `blocks` does not declare, or
/// does not declare the field of.
pub(crate) fn fields_with(walk: &Walk, blocks: &Blocks) -> Result<Vec<Field>, String> {
    let mut out: BTreeMap<String, bool> = BTreeMap::new();
    for (path, block) in &walk.fields {
        let required = match block {
            None => false,
            Some(name) => {
                let leaf = path.last().map_or("", String::as_str);
                let declared = blocks.get(*name).ok_or_else(|| {
                    format!(
                        "{}: read by the block {name}, which is no struct serde fills in \
                         under src/schema or src/project",
                        dotted(path)
                    )
                })?;
                *declared.get(leaf).ok_or_else(|| {
                    format!(
                        "{}: the block {name} declares no field serde reads as {leaf:?}",
                        dotted(path)
                    )
                })?
            }
        };
        // Required where it is required anywhere it is read.
        *out.entry(dotted(path)).or_default() |= required;
    }
    Ok(out
        .into_iter()
        .map(|(path, required)| Field { path, required })
        .collect())
}

/// Every field of a file of `kind`, as [`fields_with`] says them by this
/// crate's own sources.
pub(crate) fn fields(kind: Kind) -> Vec<Field> {
    let blocks = blocks(&block_sources()).unwrap_or_else(|why| panic!("{why}"));
    fields_with(&walked(kind), &blocks).unwrap_or_else(|why| panic!("{why}"))
}

/// Every field's path either file writes, once, in their order.
pub(crate) fn every_path() -> BTreeSet<String> {
    Kind::BOTH
        .into_iter()
        .flat_map(|kind| every_field(kind).into_iter().map(|path| dotted(&path)))
        .collect()
}

/// The blocks serde fills in, by their type's name: each field serde reads,
/// by the name it reads it as, and whether a file must write it.
pub(crate) type Blocks = BTreeMap<String, BTreeMap<String, bool>>;

/// The blocks serde fills in that the Rust files under `directories`
/// declare: each struct that derives `Deserialize`, and each of its fields
/// serde does not skip, by the name serde reads it as -- `rename` -- and
/// required where neither the field nor the struct has a default of
/// serde's and its type is no `Option`.
///
/// # Errors
///
/// A directory that is not there or holds no such struct -- nothing read
/// is no pass -- and a file that is not Rust.
pub(crate) fn blocks(directories: &[PathBuf]) -> Result<Blocks, String> {
    let mut out = Blocks::new();
    for directory in directories {
        let mut files = Vec::new();
        rust_files(directory, &mut files)?;
        for file in files {
            let text = std::fs::read_to_string(&file)
                .map_err(|error| format!("{}: {}", file.display(), atomos_error::said(&error)))?;
            let parsed = syn::parse_file(&text).map_err(|error| {
                format!(
                    "{}: not Rust: {}",
                    file.display(),
                    atomos_error::said(&error)
                )
            })?;
            structs(&parsed.items, &mut out)
                .map_err(|error| format!("{}: {}", file.display(), atomos_error::said(&error)))?;
        }
    }
    if out.is_empty() {
        return Err(format!(
            "no struct serde fills in under {}",
            directories
                .iter()
                .map(|directory| directory.display().to_string())
                .collect::<Vec<_>>()
                .join(" or ")
        ));
    }
    Ok(out)
}

/// The Rust files under `directory`, at any depth, into `out`.
fn rust_files(directory: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = std::fs::read_dir(directory).map_err(|error| {
        format!(
            "{} is not there: {}",
            directory.display(),
            atomos_error::said(&error)
        )
    })?;
    for entry in entries {
        let path = entry
            .map_err(|error| format!("{}: {}", directory.display(), atomos_error::said(&error)))?
            .path();
        if path.is_dir() {
            rust_files(&path, out)?;
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            out.push(path);
        }
    }
    Ok(())
}

/// The structs among `items` -- and in their inline modules -- that derive
/// `Deserialize`, into `out`.
fn structs(items: &[syn::Item], out: &mut Blocks) -> syn::Result<()> {
    for item in items {
        match item {
            syn::Item::Struct(declared) if derives_deserialize(&declared.attrs) => {
                let whole = serde_says(&declared.attrs)?.default;
                let mut fields = BTreeMap::new();
                for field in &declared.fields {
                    let Some(ident) = &field.ident else { continue };
                    let said = serde_says(&field.attrs)?;
                    if said.skip {
                        continue;
                    }
                    let name = said.rename.unwrap_or_else(|| ident.to_string());
                    let required = !(whole || said.default || is_option(&field.ty));
                    fields.insert(name, required);
                }
                let name = declared.ident.to_string();
                if out.get(&name).is_some_and(|known| *known != fields) {
                    return Err(syn::Error::new(
                        declared.ident.span(),
                        format!(
                            "{name} is declared twice, with other fields: the walk knows a \
                             block by its name"
                        ),
                    ));
                }
                out.insert(name, fields);
            }
            syn::Item::Mod(module) => {
                if let Some((_, inner)) = &module.content {
                    structs(inner, out)?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Whether `attributes` derive a path ending in `Deserialize`.
fn derives_deserialize(attributes: &[syn::Attribute]) -> bool {
    attributes.iter().any(|attribute| {
        attribute.path().is_ident("derive")
            && attribute
                .parse_args_with(
                    syn::punctuated::Punctuated::<syn::Path, syn::Token![,]>::parse_terminated,
                )
                .is_ok_and(|paths| {
                    paths.iter().any(|path| {
                        path.segments
                            .last()
                            .is_some_and(|last| last.ident == "Deserialize")
                    })
                })
    })
}

/// What a struct's or a field's `#[serde(...)]` attributes say that the
/// walk's reading needs.
#[derive(Debug, Default)]
struct Said {
    default: bool,
    skip: bool,
    rename: Option<String>,
}

/// What `attributes` say to serde: a default, a skip, a name to read under.
fn serde_says(attributes: &[syn::Attribute]) -> syn::Result<Said> {
    let mut said = Said::default();
    for attribute in attributes
        .iter()
        .filter(|attribute| attribute.path().is_ident("serde"))
    {
        attribute.parse_nested_meta(|meta| {
            if meta.path.is_ident("default") {
                said.default = true;
            } else if meta.path.is_ident("skip") || meta.path.is_ident("skip_deserializing") {
                said.skip = true;
            } else if meta.path.is_ident("rename") && meta.input.peek(syn::Token![=]) {
                let name: syn::LitStr = meta.value()?.parse()?;
                said.rename = Some(name.value());
                return Ok(());
            } else if meta.path.is_ident("rename") {
                // `rename(deserialize = "...")`: the name it is read under.
                return meta.parse_nested_meta(|inner| {
                    let name: syn::LitStr = inner.value()?.parse()?;
                    if inner.path.is_ident("deserialize") {
                        said.rename = Some(name.value());
                    }
                    Ok(())
                });
            }
            // Whatever else it says, passed over: `deserialize_with = "..."`,
            // `default = "..."`, `rename_all(...)`.
            if meta.input.peek(syn::Token![=]) {
                let _: syn::Expr = meta.value()?.parse()?;
            } else if meta.input.peek(syn::token::Paren) {
                meta.parse_nested_meta(|inner| {
                    if inner.input.peek(syn::Token![=]) {
                        let _: syn::Expr = inner.value()?.parse()?;
                    }
                    Ok(())
                })?;
            }
            Ok(())
        })?;
    }
    Ok(said)
}

/// Whether `ty` is an `Option`, by the last step of its path: what serde's
/// derive reads as absent where the field is.
fn is_option(ty: &syn::Type) -> bool {
    matches!(ty, syn::Type::Path(path)
        if path.qself.is_none()
            && path.path.segments.last().is_some_and(|last| last.ident == "Option"))
}
