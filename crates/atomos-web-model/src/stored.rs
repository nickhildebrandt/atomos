// SPDX-License-Identifier: Apache-2.0

//! The model's files, one way: a format's name on a line of its own, then
//! CBOR (decision 0322) in RFC 8949's deterministic form.
//!
//! **The first line** is the format's name and nothing more (CONTRIBUTING
//! §13a, C-FORMATS-3): `atomos-web-bookmarks`, no version. A file whose
//! first bytes are another name is none of this format's, and is refused
//! as such before a byte of its CBOR is read.
//!
//! **What follows** is one data item -- a session, the bookmarks, a site's
//! settings -- or, for the history's log, a run of them, each framed as a
//! record of the append form (`atomos-append`). Each is read under
//! an [`atomos_cbor::Admission`] the format states: its most bytes, sixteen
//! levels of nesting, no tag, no float, and the deterministic form
//! required, since the model is the one writer and a file in another form
//! is a file something else changed.
//!
//! **A whole file is replaced** through
//! `atomos_syscall_process::replacement` (CONTRIBUTING §5d rule 52):
//! written beside its name, synced, then given the name, so that a reader
//! -- the next start, after a crash or a power cut -- meets the old content
//! or the new, whole. The model's files are the person's and the browser's
//! own: mode 0600.

use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use atomos_cbor::{Admission, Form, Integer, Map, Value};
use atomos_syscall_process::replacement::{self, Attributes, Existing};

use crate::address::{self, Address, Origin};
use crate::moment::Moment;

/// The mode of every file the model writes: the browser's own.
pub(crate) const MODE: u32 = 0o600;

/// The most a file's next number to give may be, 2^62: far beyond the
/// windows, tabs and downloads a browser ever numbers, and far below where
/// counting on from it would overflow.
pub(crate) const MOST_NEXT: u64 = 1 << 62;

/// How deep a file's items nest: a session's windows, their tabs, their
/// entries and an entry's fields, with room to spare.
const DEPTH: u8 = 16;

/// A format of the model's own: its name, written as its first line, and
/// the most bytes a file of it may take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Format {
    /// The first line, the format's name and its line feed.
    pub(crate) magic: &'static [u8],
    /// The most bytes a file of the format may take.
    pub(crate) most: usize,
}

impl Format {
    /// What a reader of the format admits of the CBOR after its name.
    pub(crate) const fn admission(self) -> Admission<'static> {
        Admission {
            depth: DEPTH,
            length: self.most,
            tags: &[],
            floats: false,
            form: Some(Form::Deterministic),
        }
    }

    /// The name, without its line feed.
    pub(crate) fn name(self) -> String {
        String::from_utf8_lossy(self.magic.strip_suffix(b"\n").unwrap_or(self.magic)).into_owned()
    }

    /// The CBOR after the format's name in `bytes`.
    ///
    /// # Errors
    ///
    /// Where the file is larger than the format allows, or begins with
    /// anything but its name.
    pub(crate) fn body(self, bytes: &[u8]) -> Result<&[u8], Error> {
        if bytes.len() > self.most + self.magic.len() {
            return Err(Error::TooLarge {
                format: self.name(),
                length: bytes.len(),
                most: self.most,
            });
        }
        bytes
            .strip_prefix(self.magic)
            .ok_or_else(|| Error::NotThisFormat {
                format: self.name(),
            })
    }

    /// `bytes`, a file of the format, written whole to `path` by
    /// replacement.
    ///
    /// # Errors
    ///
    /// Where they are more than a reader of the format reads -- what they
    /// hold is then not kept, and the file is left as it was -- or cannot
    /// be written.
    pub(crate) fn replace(self, path: &Path, bytes: &[u8]) -> Result<(), Error> {
        self.body(bytes)?;
        replace(path, bytes).map_err(self.failed(path, "written"))
    }

    /// The contents of the file of the format at `path`, none where it is
    /// not there.
    ///
    /// # Errors
    ///
    /// Where the file is there and cannot be read.
    pub(crate) fn contents(self, path: &Path) -> Result<Option<Vec<u8>>, Error> {
        match fs::read(path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(self.failed(path, "read")(error)),
        }
    }

    /// What makes an I/O error at `path`, a file of the format, which
    /// failed being `action`.
    pub(crate) fn failed(
        self,
        path: &Path,
        action: &'static str,
    ) -> impl FnOnce(io::Error) -> Error {
        let path = path.to_owned();
        move |source| Error::Io {
            format: self.name(),
            path,
            action,
            source,
        }
    }

    /// The one item a file of the format holds.
    ///
    /// # Errors
    ///
    /// Those of [`Format::body`], and CBOR the admission refuses.
    pub(crate) fn read(self, bytes: &[u8]) -> Result<Value, Error> {
        let body = self.body(bytes)?;
        let decoded = atomos_cbor::read(body, &self.admission()).map_err(|error| Error::Cbor {
            format: self.name(),
            at: self.magic.len() + error.at,
            source: error,
        })?;
        Ok(decoded.value)
    }

    /// The bytes of a file of the format holding `value`.
    pub(crate) fn written(self, value: &Value) -> Vec<u8> {
        let mut bytes = self.magic.to_vec();
        bytes.extend(item(value));
        bytes
    }
}

/// `value` written in the deterministic form, which every value has: the
/// codec refuses a value only in CTAP2's form, and only for a tag
/// (`atomos_cbor::write`), so the default is never taken.
pub(crate) fn item(value: &Value) -> Vec<u8> {
    atomos_cbor::write(value, Form::Deterministic).unwrap_or_default()
}

atomos_error::error! {
    /// Why a file of the model's could not be read or written.
    #[derive(Debug)]
    pub enum Error {
        /// The file could not be read or written. Its text names the file by
        /// its format alone: a path under a person's home is the caller's to
        /// read, never said (decision 0122).
        #[error("the {format} file could not be {action}")]
        Io {
            /// The format.
            format: String,
            /// The file.
            path: PathBuf,
            /// What was done: "read" or "written".
            action: &'static str,
            /// What the kernel answered.
            #[source]
            source: io::Error,
        },
        /// Larger than the format allows.
        #[error("the {format} file is {length} bytes long, more than the {most} it may take")]
        TooLarge {
            /// The format.
            format: String,
            /// Its length.
            length: usize,
            /// The most its format takes.
            most: usize,
        },
        /// Its first line is not the format's name.
        #[error("the file is no {format} file: its first line is not that name")]
        NotThisFormat {
            /// The format.
            format: String,
        },
        /// Its CBOR was refused.
        #[error("the {format} file's CBOR is refused at byte {at}")]
        Cbor {
            /// The format.
            format: String,
            /// The byte, counted from the file's first.
            at: usize,
            /// The codec's refusal.
            #[source]
            source: atomos_cbor::Error,
        },
        /// A record of a log's is refused by its framing (`atomos-append`): a
        /// fault no crash leaves.
        #[error("the {format} file's record at byte {at} is refused")]
        Record {
            /// The format.
            format: String,
            /// The byte the record begins at, counted from the file's first.
            at: usize,
            /// The framing's refusal.
            #[source]
            source: atomos_append::Fault,
        },
        /// A record is larger than a log's record may hold, and is not written.
        #[error("a record of the {format} file is larger than a record may hold")]
        RecordTooLarge {
            /// The format.
            format: String,
            /// The framing's refusal.
            #[source]
            source: atomos_append::TooLarge,
        },
        /// A value is not of the form its place asks.
        #[error("{place} is not {expected}")]
        Malformed {
            /// Where the value stands, `bookmark.title`.
            place: String,
            /// What it should be.
            expected: &'static str,
        },
        /// An address, an origin or a host the model does not keep.
        #[error("{place} is refused")]
        Address {
            /// Where it stands.
            place: String,
            /// Why.
            #[source]
            source: address::Error,
        },
    }
}

impl Error {
    /// The error of a value at `place` that is not `expected`.
    pub(crate) fn malformed(place: impl Into<String>, expected: &'static str) -> Self {
        Self::Malformed {
            place: place.into(),
            expected,
        }
    }
}

/// `bytes` as the whole of the file at `path`, replaced as one.
///
/// # Errors
///
/// Where the replacement could not be written, synced or named; the file
/// at `path` is then as it was.
pub(crate) fn replace(path: &Path, bytes: &[u8]) -> Result<(), io::Error> {
    replacement::replace(
        path,
        Attributes::mode(MODE),
        Existing::Replaced,
        |mut file| file.write_all(bytes),
    )
}

/// The fields of a CBOR map, each asked for by its name.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Fields<'a> {
    /// The map.
    map: &'a Map,
    /// Where it stands, for an error's place.
    place: &'a str,
}

impl<'a> Fields<'a> {
    /// The fields of `value`, which stands at `place`.
    ///
    /// # Errors
    ///
    /// Where it is no map.
    pub(crate) fn of(value: &'a Value, place: &'a str) -> Result<Self, Error> {
        value
            .as_map()
            .map(|map| Self { map, place })
            .ok_or_else(|| Error::malformed(place, "a map"))
    }

    /// Where the field `key` stands.
    fn place_of(&self, key: &str) -> String {
        format!("{}.{key}", self.place)
    }

    /// The field `key`, none where the map has none.
    pub(crate) fn optional(&self, key: &str) -> Option<&'a Value> {
        self.map.get(&Value::Text(key.to_owned()))
    }

    /// The field `key`.
    ///
    /// # Errors
    ///
    /// Where the map has none.
    pub(crate) fn get(&self, key: &str) -> Result<&'a Value, Error> {
        self.optional(key)
            .ok_or_else(|| Error::malformed(self.place_of(key), "there"))
    }

    /// The text field `key`.
    ///
    /// # Errors
    ///
    /// Where it is missing or no text.
    pub(crate) fn text(&self, key: &str) -> Result<&'a str, Error> {
        self.get(key)?
            .as_text()
            .ok_or_else(|| Error::malformed(self.place_of(key), "text"))
    }

    /// The text field `key`, none where it is null.
    ///
    /// # Errors
    ///
    /// Where it is missing, or neither text nor null.
    pub(crate) fn optional_text(&self, key: &str) -> Result<Option<&'a str>, Error> {
        match self.get(key)? {
            Value::Null => Ok(None),
            value => value
                .as_text()
                .map(Some)
                .ok_or_else(|| Error::malformed(self.place_of(key), "text or null")),
        }
    }

    /// The byte-string field `key`.
    ///
    /// # Errors
    ///
    /// Where it is missing or no byte string.
    pub(crate) fn bytes(&self, key: &str) -> Result<&'a [u8], Error> {
        self.get(key)?
            .as_bytes()
            .ok_or_else(|| Error::malformed(self.place_of(key), "a byte string"))
    }

    /// The Boolean field `key`.
    ///
    /// # Errors
    ///
    /// Where it is missing or no Boolean.
    pub(crate) fn boolean(&self, key: &str) -> Result<bool, Error> {
        self.get(key)?
            .as_bool()
            .ok_or_else(|| Error::malformed(self.place_of(key), "true or false"))
    }

    /// The array field `key`.
    ///
    /// # Errors
    ///
    /// Where it is missing or no array.
    pub(crate) fn array(&self, key: &str) -> Result<&'a [Value], Error> {
        self.get(key)?
            .as_array()
            .ok_or_else(|| Error::malformed(self.place_of(key), "an array"))
    }

    /// The integer field `key`, held to the type `T` it is read as.
    ///
    /// # Errors
    ///
    /// Where it is missing, no integer, or beyond what `T` holds.
    pub(crate) fn integer<T: TryFrom<i128>>(&self, key: &str) -> Result<T, Error> {
        integer(self.get(key)?, &self.place_of(key))
    }

    /// The field `next`, the next number the file gives: at most
    /// [`MOST_NEXT`].
    ///
    /// # Errors
    ///
    /// Where it is missing, or no such number.
    pub(crate) fn next(&self) -> Result<u64, Error> {
        let next: u64 = self.integer("next")?;
        if next > MOST_NEXT {
            return Err(Error::malformed(self.place_of("next"), "at most 2^62"));
        }
        Ok(next)
    }

    /// The integer field `key`, none where it is null.
    ///
    /// # Errors
    ///
    /// Where it is missing, or neither null nor an integer `T` holds.
    pub(crate) fn optional_integer<T: TryFrom<i128>>(&self, key: &str) -> Result<Option<T>, Error> {
        match self.get(key)? {
            Value::Null => Ok(None),
            value => integer(value, &self.place_of(key)).map(Some),
        }
    }
}

/// `value`, at `place`, as an integer of the type `T`.
///
/// # Errors
///
/// Where it is no integer, or beyond what `T` holds.
pub(crate) fn integer<T: TryFrom<i128>>(value: &Value, place: &str) -> Result<T, Error> {
    value
        .as_integer()
        .and_then(|integer| T::try_from(integer.value()).ok())
        .ok_or_else(|| Error::malformed(place, "an integer in its range"))
}

/// The text at `place`.
///
/// # Errors
///
/// Where it is no text.
pub(crate) fn text<'a>(value: &'a Value, place: &str) -> Result<&'a str, Error> {
    value
        .as_text()
        .ok_or_else(|| Error::malformed(place, "text"))
}

/// A map of the fields named.
pub(crate) fn map<const N: usize>(fields: [(&str, Value); N]) -> Value {
    let mut map = Map::new();
    for (key, value) in fields {
        map.insert(Value::Text(key.to_owned()), value);
    }
    Value::Map(map)
}

/// An integer as a value.
pub(crate) fn number(value: impl Into<i128>) -> Value {
    // Every integer the model writes is an i64 or a u64, which CBOR holds.
    Value::Integer(Integer::new(value.into()).unwrap_or(Integer::MAX))
}

/// Text as a value.
pub(crate) fn text_value(text: &str) -> Value {
    Value::Text(text.to_owned())
}

/// Text or null as a value.
pub(crate) fn optional_text_value(text: Option<&str>) -> Value {
    text.map_or(Value::Null, text_value)
}

/// An address as a value: its text, and its origin or null.
pub(crate) fn address_value(address: &Address) -> Value {
    map([
        ("origin", address.origin().map_or(Value::Null, origin_value)),
        ("text", text_value(address.text())),
    ])
}

/// An origin as a value: its scheme, host and port.
pub(crate) fn origin_value(origin: &Origin) -> Value {
    map([
        ("host", text_value(origin.host())),
        ("port", number(origin.port())),
        ("scheme", text_value(origin.scheme())),
    ])
}

/// The address at `place`.
///
/// # Errors
///
/// Where it is no address's map, or one the model does not keep.
pub(crate) fn address_of(value: &Value, place: &str) -> Result<Address, Error> {
    let fields = Fields::of(value, place)?;
    let origin = match fields.get("origin")? {
        Value::Null => None,
        origin => Some(origin_of(origin, &fields.place_of("origin"))?),
    };
    Address::new(fields.text("text")?, origin).map_err(|source| Error::Address {
        place: place.to_owned(),
        source,
    })
}

/// The origin at `place`.
///
/// # Errors
///
/// Where it is no origin's map, or one the model does not keep.
pub(crate) fn origin_of(value: &Value, place: &str) -> Result<Origin, Error> {
    let fields = Fields::of(value, place)?;
    Origin::new(
        fields.text("scheme")?,
        fields.text("host")?,
        fields.integer("port")?,
    )
    .map_err(|source| Error::Address {
        place: place.to_owned(),
        source,
    })
}

/// A moment as a value: its microseconds.
pub(crate) fn moment_value(moment: Moment) -> Value {
    number(moment.microseconds())
}

/// The moment at `place`.
///
/// # Errors
///
/// Where it is no integer a moment holds.
pub(crate) fn moment_of(value: &Value, place: &str) -> Result<Moment, Error> {
    integer(value, place).map(Moment::from_microseconds)
}

#[cfg(test)]
pub(crate) mod tests {
    use atomos_cbor::Value;

    use super::{
        Error, Fields, Format, address_of, address_value, integer, map, moment_of, moment_value,
        number, optional_text_value, origin_of, replace, text, text_value,
    };
    use crate::address::{Address, Origin};
    use crate::moment::Moment;

    const FORMAT: Format = Format {
        magic: b"atomos-web-test\n",
        most: 64,
    };

    #[test]
    fn a_file_is_its_name_then_one_deterministic_item() {
        let value = map([("b", number(2)), ("a", text_value("x"))]);
        let bytes = FORMAT.written(&value);
        assert!(bytes.starts_with(b"atomos-web-test\n"));
        assert_eq!(FORMAT.read(&bytes).unwrap(), value);
        assert_eq!(FORMAT.name(), "atomos-web-test");
    }

    #[test]
    fn a_file_of_another_name_or_too_large_is_refused() {
        assert!(matches!(
            FORMAT.read(b"atomos-web-other\n\xa0"),
            Err(Error::NotThisFormat { format }) if format == "atomos-web-test"
        ));
        let large = vec![0_u8; 64 + 17];
        assert!(matches!(
            FORMAT.read(&large),
            Err(Error::TooLarge {
                length: 81,
                most: 64,
                ..
            })
        ));
    }

    #[test]
    fn cbor_out_of_the_deterministic_form_is_refused_at_its_byte_in_the_file() {
        // A map whose keys stand out of the deterministic order.
        let mut bytes = b"atomos-web-test\n".to_vec();
        bytes.extend([0xa2, 0x61, b'b', 0x01, 0x61, b'a', 0x02]);
        let error = FORMAT.read(&bytes).unwrap_err();
        assert!(matches!(error, Error::Cbor { at, .. } if at >= 16));
        assert!(error.to_string().contains("refused at byte"));
    }

    #[test]
    fn fields_are_read_by_name_and_kind() {
        let value = map([
            ("text", text_value("t")),
            ("none", Value::Null),
            ("bytes", Value::Bytes(vec![1])),
            ("flag", Value::Bool(true)),
            ("list", Value::Array(vec![number(1)])),
            ("number", number(-5)),
        ]);
        let fields = Fields::of(&value, "thing").unwrap();
        assert_eq!(fields.text("text").unwrap(), "t");
        assert_eq!(fields.optional_text("text").unwrap(), Some("t"));
        assert_eq!(fields.optional_text("none").unwrap(), None);
        assert_eq!(fields.bytes("bytes").unwrap(), &[1]);
        assert!(fields.boolean("flag").unwrap());
        assert_eq!(fields.array("list").unwrap().len(), 1);
        assert_eq!(fields.integer::<i64>("number").unwrap(), -5);
        assert_eq!(fields.optional_integer::<i64>("number").unwrap(), Some(-5));
        assert_eq!(fields.optional_integer::<i64>("none").unwrap(), None);
        assert!(fields.optional("absent").is_none());
    }

    #[test]
    fn a_field_missing_or_of_another_kind_names_its_place() {
        let value = map([("number", number(-5)), ("text", text_value("t"))]);
        let fields = Fields::of(&value, "thing").unwrap();
        let said = |error: Error| error.to_string();
        assert_eq!(
            said(fields.get("absent").unwrap_err()),
            "thing.absent is not there"
        );
        assert_eq!(
            said(fields.text("number").unwrap_err()),
            "thing.number is not text"
        );
        assert_eq!(
            said(fields.optional_text("number").unwrap_err()),
            "thing.number is not text or null"
        );
        assert_eq!(
            said(fields.bytes("text").unwrap_err()),
            "thing.text is not a byte string"
        );
        assert_eq!(
            said(fields.boolean("text").unwrap_err()),
            "thing.text is not true or false"
        );
        assert_eq!(
            said(fields.array("text").unwrap_err()),
            "thing.text is not an array"
        );
        assert_eq!(
            said(fields.integer::<u8>("number").unwrap_err()),
            "thing.number is not an integer in its range"
        );
        assert!(fields.optional_integer::<i64>("text").is_err());
        assert_eq!(
            said(Fields::of(&number(1), "thing").unwrap_err()),
            "thing is not a map"
        );
        assert_eq!(said(text(&number(1), "x").unwrap_err()), "x is not text");
        assert_eq!(integer::<u8>(&number(7), "x").unwrap(), 7);
        assert_eq!(optional_text_value(None), Value::Null);
        assert_eq!(optional_text_value(Some("a")), text_value("a"));
    }

    #[test]
    fn an_address_and_a_moment_are_written_and_read_back() {
        let origin = Origin::new("https", "example.org", 443).unwrap();
        for address in [
            Address::new("https://example.org/", Some(origin)).unwrap(),
            Address::new("about:blank", None).unwrap(),
        ] {
            assert_eq!(address_of(&address_value(&address), "a").unwrap(), address);
        }
        let moment = Moment::from_microseconds(-42);
        assert_eq!(moment_of(&moment_value(moment), "m").unwrap(), moment);
    }

    #[test]
    fn an_address_or_origin_the_model_does_not_keep_is_refused_with_its_place() {
        let bad_text = map([("origin", Value::Null), ("text", text_value("a b"))]);
        assert_eq!(
            address_of(&bad_text, "entry.address")
                .unwrap_err()
                .to_string(),
            "entry.address is refused"
        );
        let bad_origin = map([
            ("host", text_value("A")),
            ("port", number(1)),
            ("scheme", text_value("https")),
        ]);
        assert!(matches!(
            origin_of(&bad_origin, "o"),
            Err(Error::Address { .. })
        ));
        let nested = map([("origin", bad_origin), ("text", text_value("https://a/"))]);
        assert!(
            matches!(address_of(&nested, "a"), Err(Error::Address { place, .. }) if place == "a.origin")
        );
    }

    #[test]
    fn a_file_replaced_reads_back_whole_and_a_missing_one_is_none() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("file");
        assert_eq!(FORMAT.contents(&path).unwrap(), None);
        replace(&path, b"one").unwrap();
        replace(&path, b"two").unwrap();
        assert_eq!(
            FORMAT.contents(&path).unwrap().as_deref(),
            Some(&b"two"[..])
        );
        let mode = std::fs::metadata(&path).unwrap();
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&mode.permissions()) & 0o777,
            0o600
        );
    }

    #[test]
    fn a_file_that_cannot_be_read_or_written_keeps_its_path_and_says_only_its_format() {
        let directory = tempfile::tempdir().unwrap();
        let error = FORMAT.contents(directory.path()).unwrap_err();
        assert!(
            matches!(&error, Error::Io { action: "read", path, .. } if path == directory.path())
        );
        assert_eq!(
            error.to_string(),
            "the atomos-web-test file could not be read"
        );
        let absent = directory.path().join("absent/file");
        let error = FORMAT
            .replace(&absent, &FORMAT.written(&number(1)))
            .unwrap_err();
        assert!(matches!(
            &error,
            Error::Io {
                action: "written",
                path,
                ..
            } if *path == absent
        ));
        assert_eq!(
            error.to_string(),
            "the atomos-web-test file could not be written"
        );
    }

    /// `value` with the item at `path` -- map keys, and array indices as
    /// digits -- set to `to`: how a test breaks one fact of a file.
    pub(crate) fn set(value: &mut Value, path: &[&str], to: Value) {
        let Some((first, rest)) = path.split_first() else {
            *value = to;
            return;
        };
        match value {
            Value::Map(fields) => {
                let mut rebuilt = atomos_cbor::Map::new();
                for (key, item) in fields.iter() {
                    let mut item = item.clone();
                    if key.as_text() == Some(*first) {
                        set(&mut item, rest, to.clone());
                    }
                    rebuilt.insert(key.clone(), item);
                }
                *fields = rebuilt;
            }
            Value::Array(items) => set(&mut items[first.parse::<usize>().unwrap()], rest, to),
            other => panic!("no item at {first} in {other:?}"),
        }
    }

    #[test]
    fn a_file_larger_than_its_reader_reads_is_not_written() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("file");
        let mut most = FORMAT.magic.to_vec();
        most.extend([0; 64]);
        FORMAT.replace(&path, &most).unwrap();
        let mut more = most.clone();
        more.push(0);
        let error = FORMAT.replace(&path, &more).unwrap_err();
        assert!(matches!(error, Error::TooLarge { most: 64, .. }));
        assert_eq!(std::fs::read(&path).unwrap(), most);
    }

    #[test]
    #[should_panic(expected = "no item at x")]
    fn a_test_s_change_where_there_is_no_item_fails_the_test() {
        set(&mut Value::Null, &["x"], Value::Null);
    }
}
