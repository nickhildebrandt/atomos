// SPDX-License-Identifier: Apache-2.0

//! GSettings' compiled schemas, read: what each key of a schema is -- its
//! type, its default, the values it allows -- and so the value a program
//! of the person reads for it through GSettings, given the person's
//! databases ([`crate::dconf`]).
//!
//! **The standard** is GLib's `gio/gsettingsschema.c` and `strinfo.c`, and
//! `glib-compile-schemas`, which writes `gschemas.compiled`: a GVDB file
//! ([`crate::gvdb`]) of one table per schema, each holding its `.path` and
//! one value per key -- a tuple of the key's default and its restrictions,
//! each a code and its data: `l` a default to translate, `e`, `f` and `c`
//! the strings an enumeration, flags or choices allow (GLib's `strinfo`, a
//! table of 32-bit words), `r` a range, `d` defaults per desktop.
//!
//! **A key's value** is the person's, where it is of the key's type and
//! within what the key allows -- an alias put in its target's place, as
//! GLib does -- and otherwise the key's default: the default of the first
//! of the desktops `XDG_CURRENT_DESKTOP` names that has one, or the
//! schema's.
//!
//! **What is not done.** A default marked for translation (`l`) is used as
//! written, untranslated: GLib translates it in the schema's gettext domain
//! for the person's locale, and the portal reads no catalogue. On a
//! desktop's schemas that is one key, `org.gnome.desktop.interface`'s
//! `clock-format`, whose default `'24h'` a locale of a 12-hour clock
//! translates to `'12h'` (roadmap M22.99). A schema that extends another
//! (`.extends`) is read for its own keys alone; none of the schemas the
//! portal serves extends one.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use atomos_dbus::marshalling::Endianness;
use atomos_dbus::value::{Array, Value};

use crate::dconf::Databases;
use crate::gvariant::{self, Kind};
use crate::gvdb;

atomos_error::error! {
    /// Why the compiled schemas, or a schema in them, could not be read.
    #[derive(Debug)]
    pub enum Error {
        /// The file is no GVDB file, or a schema's table is no table.
        #[error("the compiled schemas are damaged")]
        Damaged(#[from] gvdb::Error),
        /// A schema's path that is no text, or a key whose description is no
        /// `GVariant` the portal can say.
        #[error("{schema}'s {key} is described by no value the portal reads")]
        Key {
            /// The schema.
            schema: String,
            /// The key.
            key: String,
            /// Why.
            #[source]
            source: gvariant::Error,
        },
        /// A key whose description is not a tuple of its default and its
        /// restrictions.
        #[error("{schema}'s {key} is not described as glib-compile-schemas describes a key")]
        Shape {
            /// The schema.
            schema: String,
            /// The key.
            key: String,
        },
    }
}

/// A schema: where its keys are in dconf, and the keys.
#[derive(Debug, Clone, PartialEq)]
pub struct Schema {
    /// Its id: `org.gnome.desktop.interface`.
    pub id: String,
    /// Where its keys are: `/org/gnome/desktop/interface/`.
    pub path: String,
    /// Its keys by name.
    pub keys: BTreeMap<String, Key>,
}

/// One key of a schema.
#[derive(Debug, Clone, PartialEq)]
pub struct Key {
    /// Its type.
    pub kind: Kind,
    /// Its default as the schema writes it.
    pub default: Value,
    /// Its defaults per desktop, by the desktop's name.
    pub desktops: Vec<(String, Value)>,
    /// The least and the most value it allows.
    pub range: Option<(Value, Value)>,
    /// The strings it allows, as GLib's `strinfo` words, little-endian.
    pub strings: Option<Vec<u8>>,
}

/// The schemas `ids` of the compiled set `bytes`, each that is there and
/// has a path: a schema the set does not hold, or a relocatable one, has
/// no keys of a person's to read and is left out.
///
/// # Errors
///
/// [`Error`] for a damaged set, or a schema whose key cannot be read.
pub fn read(bytes: &[u8], ids: &[&str]) -> Result<Vec<Schema>, Error> {
    let root = gvdb::read(bytes)?;
    let mut schemas = Vec::new();
    for id in ids {
        let Some(table) = root.table(id) else {
            continue;
        };
        let table = table?;
        let path = match table.value(".path") {
            Some(path) => match gvariant::read(path, table.endianness()) {
                Ok((Kind::String, Value::String(path))) => path,
                Ok(_) => {
                    return Err(Error::Shape {
                        schema: (*id).to_owned(),
                        key: ".path".to_owned(),
                    });
                }
                Err(source) => {
                    return Err(Error::Key {
                        schema: (*id).to_owned(),
                        key: ".path".to_owned(),
                        source,
                    });
                }
            },
            None => continue,
        };
        let mut keys = BTreeMap::new();
        // `.path` and the like are the schema's own; `child/` names a
        // child schema, which is a schema of its own.
        for name in table
            .values()
            .filter(|name| !name.starts_with('.') && !name.ends_with('/'))
        {
            let Some(bytes) = table.value(name) else {
                continue;
            };
            keys.insert(name.to_owned(), key(id, name, bytes, table.endianness())?);
        }
        schemas.push(Schema {
            id: (*id).to_owned(),
            path,
            keys,
        });
    }
    Ok(schemas)
}

/// The key `name` of `schema`, from the variant `bytes` describing it.
fn key(schema: &str, name: &str, bytes: &[u8], endianness: Endianness) -> Result<Key, Error> {
    let shape = || Error::Shape {
        schema: schema.to_owned(),
        key: name.to_owned(),
    };
    let (Kind::Tuple(kinds), Value::Struct(fields)) =
        gvariant::read(bytes, endianness).map_err(|source| Error::Key {
            schema: schema.to_owned(),
            key: name.to_owned(),
            source,
        })?
    else {
        return Err(shape());
    };
    // A tuple has a member: `()` is no value D-Bus says, refused when read.
    let mut fields = fields.into_iter();
    let (kind, default) = kinds
        .into_iter()
        .next()
        .zip(fields.next())
        .ok_or_else(shape)?;
    let mut key = Key {
        kind,
        default,
        desktops: Vec::new(),
        range: None,
        strings: None,
    };
    for restriction in fields {
        let Value::Struct(parts) = restriction else {
            return Err(shape());
        };
        let [Value::Byte(code), data] = <[Value; 2]>::try_from(parts).map_err(|_| shape())? else {
            return Err(shape());
        };
        match (code, data) {
            // A default to translate: used as written (the module says why).
            (b'l', _) => {}
            (b'e' | b'f' | b'c', Value::Array(words)) => {
                let mut strings = Vec::new();
                for word in words.items() {
                    let Value::Uint32(word) = word else {
                        return Err(shape());
                    };
                    strings.extend_from_slice(&word.to_le_bytes());
                }
                key.strings = Some(strings);
            }
            (b'r', Value::Struct(bounds)) => {
                let [least, most] = <[Value; 2]>::try_from(bounds).map_err(|_| shape())?;
                key.range = Some((least, most));
            }
            (b'd', Value::Array(desktops)) => {
                for entry in desktops.into_items() {
                    key.desktops.push(desktop(entry).ok_or_else(shape)?);
                }
            }
            _ => return Err(shape()),
        }
    }
    Ok(key)
}

/// A desktop's name and its default, from an entry of `a{sv}`.
fn desktop(entry: Value) -> Option<(String, Value)> {
    if let Value::DictEntry(entry) = entry
        && let (Value::String(desktop), Value::Variant(value)) = *entry
    {
        Some((desktop, *value))
    } else {
        None
    }
}

/// The largest value of a person's the portal reads: far beyond any
/// setting's (the largest, XSETTINGS' overrides, holds a few hundred
/// bytes), and a bound on what one read value costs -- its every byte
/// would be a value of its own.
pub const LARGEST_VALUE: usize = 64 << 10;

impl Key {
    /// Its value for a person whose databases hold `stored` for it -- a
    /// variant's bytes in a byte order -- on the desktops `desktops`: the
    /// default where what is stored is larger than [`LARGEST_VALUE`], no
    /// value D-Bus says, of another type, or not allowed.
    #[must_use]
    pub fn value(&self, stored: Option<(&[u8], Endianness)>, desktops: &[&str]) -> Value {
        stored
            .filter(|(bytes, _)| bytes.len() <= LARGEST_VALUE)
            .and_then(|(bytes, endianness)| gvariant::read(bytes, endianness).ok())
            .filter(|(kind, _)| *kind == self.kind)
            .and_then(|(_, value)| self.fixed(value))
            .unwrap_or_else(|| self.default_for(desktops))
    }

    /// Its default on the desktops `desktops`: the first's that has one of
    /// the key's type, or the schema's.
    fn default_for(&self, desktops: &[&str]) -> Value {
        desktops
            .iter()
            .find_map(|desktop| {
                self.desktops
                    .iter()
                    .find(|(name, value)| {
                        name == desktop && Some(value.type_of()) == self.kind.dbus()
                    })
                    .map(|(_, value)| value.clone())
            })
            .unwrap_or_else(|| self.default.clone())
    }

    /// `value` where the key allows it, an alias put in its target's
    /// place: `None` where it allows it not.
    fn fixed(&self, value: Value) -> Option<Value> {
        if let Some((least, most)) = &self.range {
            return (compare(least, &value) != Some(Ordering::Greater)
                && compare(&value, most) != Some(Ordering::Greater))
            .then_some(value);
        }
        let Some(strings) = &self.strings else {
            return Some(value);
        };
        match value {
            Value::String(text) => allowed(strings, &text).map(Value::String),
            Value::Array(array) => {
                let element = array.element().clone();
                let items = array
                    .into_items()
                    .into_iter()
                    .map(|item| match item {
                        Value::String(text) => allowed(strings, &text).map(Value::String),
                        other => Some(other),
                    })
                    .collect::<Option<Vec<_>>>()?;
                Array::new(element, items).ok().map(Value::Array)
            }
            other => Some(other),
        }
    }

    /// The number an enumeration's string `text` stands for, as
    /// `g_settings_get_enum` answers.
    #[must_use]
    pub fn number(&self, text: &str) -> Option<u32> {
        let strings = self.strings.as_deref()?;
        let at = find(strings, text, false)?;
        word(strings, at - 4)
    }
}

/// The two values in their order, where both are numbers of one type.
fn compare(left: &Value, right: &Value) -> Option<Ordering> {
    match (left, right) {
        (Value::Byte(left), Value::Byte(right)) => Some(left.cmp(right)),
        (Value::Int16(left), Value::Int16(right)) => Some(left.cmp(right)),
        (Value::Uint16(left), Value::Uint16(right)) => Some(left.cmp(right)),
        (Value::Int32(left), Value::Int32(right)) => Some(left.cmp(right)),
        (Value::Uint32(left), Value::Uint32(right)) => Some(left.cmp(right)),
        (Value::Int64(left), Value::Int64(right)) => Some(left.cmp(right)),
        (Value::Uint64(left), Value::Uint64(right)) => Some(left.cmp(right)),
        (Value::Double(left), Value::Double(right)) => left.partial_cmp(right),
        _ => None,
    }
}

/// `text` where `strings` allow it, or the string it is an alias of.
fn allowed(strings: &[u8], text: &str) -> Option<String> {
    if find(strings, text, false).is_some() {
        return Some(text.to_owned());
    }
    // An alias's word before it holds the index of its target's word.
    let at = find(strings, text, true)?;
    let target = usize::try_from(word(strings, at - 4)?).ok()?;
    let start = target.checked_add(1)?.checked_mul(4)?.checked_add(1)?;
    let rest = strings.get(start..)?;
    let end = rest.iter().position(|&byte| byte == 0)?;
    std::str::from_utf8(&rest[..end]).ok().map(str::to_owned)
}

/// The little-endian word at byte `at`.
fn word(strings: &[u8], at: usize) -> Option<u32> {
    strings
        .get(at..at + 4)
        .map(|bytes| u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Where in `strings` the entry of `text` begins -- a string's, or with
/// `alias` an alias's -- at a word after the first, as GLib's
/// `strinfo_find_string` looks: the marker byte (`0xff`, an alias `0xfe`),
/// the text, its zero, zeros to the word's end and `0xff` as the last byte
/// of the last word.
fn find(strings: &[u8], text: &str, alias: bool) -> Option<usize> {
    let words = (text.len().saturating_add(6) / 4).max(2);
    if words > 17 || text.contains('\0') {
        return None;
    }
    let mut entry = vec![0_u8; words * 4];
    entry[0] = if alias { 0xfe } else { 0xff };
    entry[1..=text.len()].copy_from_slice(text.as_bytes());
    *entry.last_mut()? = 0xff;
    (4..strings.len())
        .step_by(4)
        .find(|&at| strings.get(at..at + entry.len()) == Some(entry.as_slice()))
}

/// The value of every key of `schema` for the person, by name.
#[must_use]
pub fn values(
    schema: &Schema,
    databases: &Databases,
    desktops: &[&str],
) -> BTreeMap<String, Value> {
    schema
        .keys
        .iter()
        .filter(|(_, key)| key.kind.dbus().is_some())
        .map(|(name, key)| {
            let stored = databases.value(&format!("{}{name}", schema.path));
            (name.clone(), key.value(stored, desktops))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use atomos_dbus::marshalling::Endianness;
    use atomos_dbus::signature::Type;
    use atomos_dbus::value::{Array, Value};

    use super::{Error, Key, allowed, find, read};
    use crate::gvariant::Kind;
    use crate::gvdb::tests::{Entry, file};

    /// GLib's `strinfo` of `entries`: each a number and its string, an
    /// alias naming its target's index among them.
    fn strinfo(entries: &[(u32, &str, Option<usize>)]) -> Vec<u8> {
        let mut words: Vec<u8> = Vec::new();
        let mut starts = Vec::new();
        for (number, text, alias) in entries {
            starts.push(words.len() / 4);
            let number = alias.map_or(*number, |target| {
                u32::try_from(starts[target]).expect("few")
            });
            words.extend_from_slice(&number.to_le_bytes());
            let size = ((text.len() + 6) / 4).max(2) * 4;
            let mut entry = vec![0_u8; size];
            entry[0] = if alias.is_some() { 0xfe } else { 0xff };
            entry[1..=text.len()].copy_from_slice(text.as_bytes());
            entry[size - 1] = 0xff;
            words.extend_from_slice(&entry);
        }
        words
    }

    /// A key of `kind` defaulting to `default`.
    fn key(kind: &str, default: Value) -> Key {
        Key {
            kind: Kind::read(kind).expect("a type"),
            default,
            desktops: Vec::new(),
            range: None,
            strings: None,
        }
    }

    /// A variant of `kind` holding `bytes`.
    fn variant(bytes: &[u8], kind: &str) -> Vec<u8> {
        let mut written = bytes.to_vec();
        written.push(0);
        written.extend_from_slice(kind.as_bytes());
        written
    }

    #[test]
    fn strings_are_found_as_glib_finds_them_and_aliases_followed() {
        // GDesktopColorScheme, with an alias of GLib's kind.
        let strings = strinfo(&[
            (0, "default", None),
            (1, "prefer-dark", None),
            (2, "prefer-light", None),
            (0, "dark", Some(1)),
        ]);
        assert!(find(&strings, "prefer-dark", false).is_some());
        assert_eq!(find(&strings, "prefer", false), None);
        assert_eq!(find(&strings, "dark", false), None);
        assert_eq!(allowed(&strings, "dark").as_deref(), Some("prefer-dark"));
        assert_eq!(allowed(&strings, "light"), None);
        assert_eq!(find(&strings, &"x".repeat(80), false), None);
        assert_eq!(find(&strings, "a\0b", false), None);
        let mut enumeration = key("s", Value::from("default"));
        enumeration.strings = Some(strings);
        assert_eq!(enumeration.number("prefer-light"), Some(2));
        assert_eq!(enumeration.number("nothing"), None);
        assert_eq!(key("s", Value::from("a")).number("a"), None);
    }

    #[test]
    fn the_person_s_value_is_taken_where_the_key_allows_it() {
        let mut enumeration = key("s", Value::from("default"));
        enumeration.strings = Some(strinfo(&[
            (0, "default", None),
            (1, "prefer-dark", None),
            (0, "dark", Some(1)),
        ]));
        let stored = variant(b"prefer-dark\0", "s");
        assert_eq!(
            enumeration.value(Some((&stored, Endianness::Little)), &[]),
            Value::from("prefer-dark")
        );
        let alias = variant(b"dark\0", "s");
        assert_eq!(
            enumeration.value(Some((&alias, Endianness::Little)), &[]),
            Value::from("prefer-dark")
        );
        let stranger = variant(b"purple\0", "s");
        assert_eq!(
            enumeration.value(Some((&stranger, Endianness::Little)), &[]),
            Value::from("default")
        );
        // A value of another type, or none that reads: the default.
        let number = variant(&[1, 0, 0, 0], "u");
        assert_eq!(
            enumeration.value(Some((&number, Endianness::Little)), &[]),
            Value::from("default")
        );
        // A text larger than any setting's, and the largest read: the
        // variant's bytes are the text's, its zero, a zero and its type.
        let largest = super::LARGEST_VALUE - 3;
        let text = key("s", Value::from("default"));
        let stored = |length: usize| {
            let mut bytes = vec![b'a'; length];
            bytes.push(0);
            variant(&bytes, "s")
        };
        let larger = text.value(Some((&stored(largest + 1), Endianness::Little)), &[]);
        assert_eq!(larger, Value::from("default"));
        let read = text.value(Some((&stored(largest), Endianness::Little)), &[]);
        assert_eq!(read.string().map(str::len), Some(largest));
        assert_eq!(
            enumeration.value(Some((b"broken", Endianness::Little)), &[]),
            Value::from("default")
        );
        assert_eq!(enumeration.value(None, &[]), Value::from("default"));
        // A key that restricts nothing takes any value of its type.
        let free = key("i", Value::Int32(0));
        let stored = variant(&7_i32.to_le_bytes(), "i");
        assert_eq!(
            free.value(Some((&stored, Endianness::Little)), &[]),
            Value::Int32(7)
        );
        // A boolean under strings is no string to hold to them.
        let mut odd = key("b", Value::Boolean(false));
        odd.strings = Some(Vec::new());
        let stored = variant(&[1], "b");
        assert_eq!(
            odd.value(Some((&stored, Endianness::Little)), &[]),
            Value::Boolean(true)
        );
    }

    #[test]
    fn flags_are_held_element_by_element() {
        let mut flags = key(
            "as",
            Value::Array(Array::new(Type::String, Vec::new()).expect("empty")),
        );
        flags.strings = Some(strinfo(&[
            (1, "a", None),
            (2, "b", None),
            (0, "bee", Some(1)),
        ]));
        let good = variant(b"a\0bee\0\x02\x06", "as");
        assert_eq!(
            flags.value(Some((&good, Endianness::Little)), &[]),
            Value::Array(
                Array::new(Type::String, vec![Value::from("a"), Value::from("b")])
                    .expect("strings")
            )
        );
        let bad = variant(b"a\0c\0\x02\x04", "as");
        assert_eq!(
            flags.value(Some((&bad, Endianness::Little)), &[]),
            Value::Array(Array::new(Type::String, Vec::new()).expect("empty"))
        );
        // An array of numbers under strings is held to nothing.
        let mut numbers = key(
            "ai",
            Value::Array(Array::new(Type::Int32, Vec::new()).expect("empty")),
        );
        numbers.strings = Some(Vec::new());
        let stored = variant(&[5, 0, 0, 0], "ai");
        assert_eq!(
            numbers.value(Some((&stored, Endianness::Little)), &[]),
            Value::Array(Array::new(Type::Int32, vec![Value::Int32(5)]).expect("numbers"))
        );
    }

    /// A type, its range's ends, a value inside and one outside.
    type Case = (&'static str, Value, Value, Vec<u8>, Vec<u8>);

    #[test]
    fn a_range_holds_every_numeric_type() {
        let cases: [Case; 8] = [
            ("y", Value::Byte(1), Value::Byte(3), vec![2], vec![4]),
            (
                "n",
                Value::Int16(1),
                Value::Int16(3),
                2_i16.to_le_bytes().to_vec(),
                4_i16.to_le_bytes().to_vec(),
            ),
            (
                "q",
                Value::Uint16(1),
                Value::Uint16(3),
                2_u16.to_le_bytes().to_vec(),
                4_u16.to_le_bytes().to_vec(),
            ),
            (
                "i",
                Value::Int32(1),
                Value::Int32(3),
                2_i32.to_le_bytes().to_vec(),
                0_i32.to_le_bytes().to_vec(),
            ),
            (
                "u",
                Value::Uint32(1),
                Value::Uint32(3),
                2_u32.to_le_bytes().to_vec(),
                4_u32.to_le_bytes().to_vec(),
            ),
            (
                "x",
                Value::Int64(1),
                Value::Int64(3),
                2_i64.to_le_bytes().to_vec(),
                4_i64.to_le_bytes().to_vec(),
            ),
            (
                "t",
                Value::Uint64(1),
                Value::Uint64(3),
                2_u64.to_le_bytes().to_vec(),
                4_u64.to_le_bytes().to_vec(),
            ),
            (
                "d",
                Value::Double(1.0),
                Value::Double(3.0),
                2.0_f64.to_le_bytes().to_vec(),
                4.0_f64.to_le_bytes().to_vec(),
            ),
        ];
        for (kind, least, most, inside, outside) in cases {
            let mut ranged = key(kind, least.clone());
            ranged.range = Some((least.clone(), most));
            let stored = variant(&inside, kind);
            assert_ne!(
                ranged.value(Some((&stored, Endianness::Little)), &[]),
                least,
                "{kind}"
            );
            let stored = variant(&outside, kind);
            assert_eq!(
                ranged.value(Some((&stored, Endianness::Little)), &[]),
                least,
                "{kind}"
            );
        }
        // A range of a type no order is defined for holds nothing.
        let mut strange = key("s", Value::from("a"));
        strange.range = Some((Value::from("a"), Value::from("c")));
        let stored = variant(b"b\0", "s");
        assert_eq!(
            strange.value(Some((&stored, Endianness::Little)), &[]),
            Value::from("b")
        );
    }

    #[test]
    fn a_desktop_s_default_comes_before_the_schema_s() {
        let mut layout = key("s", Value::from("appmenu:close"));
        layout.desktops = vec![
            ("GNOME".to_owned(), Value::from("appmenu:minimize,close")),
            ("Odd".to_owned(), Value::Int32(1)),
        ];
        assert_eq!(
            layout.value(None, &["Odd", "GNOME"]),
            Value::from("appmenu:minimize,close")
        );
        assert_eq!(layout.value(None, &["KDE"]), Value::from("appmenu:close"));
    }

    /// The description of a key glib-compile-schemas writes: `(<default>
    /// (y<data>)...)` as a variant, `kind` its type.
    fn described(fields: &[u8], kind: &str) -> Vec<u8> {
        variant(fields, kind)
    }

    #[test]
    fn a_compiled_set_is_read_for_the_schemas_asked_for() {
        // (s): the default 'a' alone; (b): false; a path.
        let path = variant(b"/org/x/\0", "s");
        let string_key = described(b"a\0", "(s)");
        let boolean_key = described(&[0], "(b)");
        let relocatable_key = described(&[1], "(b)");
        let bytes = file(
            &[
                Entry::Table(
                    "org.x",
                    vec![
                        Entry::Value(".path", &path),
                        Entry::Value("name", &string_key),
                        Entry::Value("flag", &boolean_key),
                        Entry::Raw("child/", u32::MAX, b'v', b""),
                        Entry::Dangling("unreadable"),
                    ],
                ),
                Entry::Table(
                    "org.relocatable",
                    vec![Entry::Value("flag", &relocatable_key)],
                ),
            ],
            *b"GVariant",
        );
        let schemas = read(&bytes, &["org.x", "org.relocatable", "org.missing"]).expect("read");
        assert_eq!(schemas.len(), 1);
        assert_eq!(schemas[0].id, "org.x");
        assert_eq!(schemas[0].path, "/org/x/");
        assert_eq!(schemas[0].keys["name"].default, Value::from("a"));
        assert_eq!(schemas[0].keys["flag"].default, Value::Boolean(false));
        assert!(!schemas[0].keys.contains_key("child/"));
        assert!(!schemas[0].keys.contains_key("unreadable"));
    }

    #[test]
    fn restrictions_are_read_from_a_key_s_description() {
        // (u(y(uu))): 5, ranged 1 to 9.
        let mut ranged = 5_u32.to_le_bytes().to_vec();
        ranged.extend_from_slice(&[b'r', 0, 0, 0]);
        ranged.extend_from_slice(&1_u32.to_le_bytes());
        ranged.extend_from_slice(&9_u32.to_le_bytes());
        let ranged = described(&ranged, "(u(y(uu)))");
        // (s(yau)): 'a', padding to the tuple's 4, choices of one word; then
        // the offset of 'a\0'.
        let mut choices = b"a\0".to_vec();
        choices.extend_from_slice(&[0, 0]);
        choices.extend_from_slice(&[b'c', 0, 0, 0]);
        choices.extend_from_slice(&7_u32.to_le_bytes());
        choices.push(2);
        let choices = described(&choices, "(s(yau))");
        // (s(y(ys))): translated.
        let translated = described(b"a\0lmc\0\x02", "(s(y(ys)))");
        let path = variant(b"/r/\0", "s");
        let bytes = file(
            &[Entry::Table(
                "r",
                vec![
                    Entry::Value(".path", &path),
                    Entry::Value("ranged", &ranged),
                    Entry::Value("choices", &choices),
                    Entry::Value("translated", &translated),
                ],
            )],
            *b"GVariant",
        );
        let schemas = read(&bytes, &["r"]).expect("read");
        let keys = &schemas[0].keys;
        assert_eq!(
            keys["ranged"].range,
            Some((Value::Uint32(1), Value::Uint32(9)))
        );
        assert_eq!(keys["choices"].strings, Some(7_u32.to_le_bytes().to_vec()));
        assert_eq!(keys["translated"].default, Value::from("a"));
    }

    #[test]
    fn a_key_described_otherwise_is_refused() {
        let path = variant(b"/r/\0", "s");
        for (described, kind) in [
            (&b"a\0"[..], "s"),
            (&[][..], "()"),
            (&b"a\0zb\0\x02"[..], "(s(ys))"),
            (&b"a\0z\x02"[..], "(sy)"),
            (&b"\0\0\0\0z\0\0\0\x01\0\0\0"[..], "(u(yu))"),
            (&b"a\0c\x07\x02"[..], "(s(yay))"),
            (&b"a\0dx\0\x02\x02"[..], "(s(yas))"),
            (&b"a\0r\x01\x02"[..], "(s(y(y)))"),
            (&b"a\0\x01x\x02"[..], "(s(by))"),
        ] {
            let description = variant(described, kind);
            let bytes = file(
                &[Entry::Table(
                    "r",
                    vec![
                        Entry::Value(".path", &path),
                        Entry::Value("k", &description),
                    ],
                )],
                *b"GVariant",
            );
            assert!(
                matches!(
                    read(&bytes, &["r"]),
                    Err(Error::Shape { .. } | Error::Key { .. })
                ),
                "{kind}"
            );
        }
        let number = variant(&[1, 0, 0, 0], "u");
        let bytes = file(
            &[Entry::Table("r", vec![Entry::Value(".path", &number)])],
            *b"GVariant",
        );
        assert!(matches!(read(&bytes, &["r"]), Err(Error::Shape { .. })));
        let broken = variant(b"/r/", "s");
        let bytes = file(
            &[Entry::Table("r", vec![Entry::Value(".path", &broken)])],
            *b"GVariant",
        );
        assert!(matches!(read(&bytes, &["r"]), Err(Error::Key { .. })));
        assert!(matches!(read(b"nothing", &["r"]), Err(Error::Damaged(_))));
        let bytes = file(&[Entry::Raw("r", u32::MAX, b'H', b"")], *b"GVariant");
        assert!(matches!(read(&bytes, &["r"]), Err(Error::Damaged(_))));
    }
}
