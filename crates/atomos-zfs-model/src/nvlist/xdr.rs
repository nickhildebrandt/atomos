// SPDX-License-Identifier: Apache-2.0

//! A name-value list packed in XDR, as libnvpair packs and unpacks it
//! (`nvs_xdr_*` of `module/nvpair/nvpair.c`, OpenZFS 2.4.5).
//!
//! The stream: four bytes of header -- the encoding, `NV_ENCODE_XDR` (1),
//! the host's byte order, two reserved -- then the list. A list is its
//! version (`NV_VERSION`, 0) and its flags, its pairs, and two zero words.
//! A pair is two sizes -- of the pair in the stream, and of the pair
//! unpacked in memory (`nvp_size`), which libnvpair allocates by and holds
//! the unpacked pair to exactly -- its name, its type, its number of
//! elements, and its value: every number in four bytes at least, as XDR
//! has no smaller unit, big-endian; a string its length, its bytes and
//! nought to three bytes to the next four; an array its count and its
//! elements -- but an array of bytes its bytes alone, and one of strings
//! or of lists its elements alone; an array of no element nothing at all.

use super::{Kind, NvList, UNIQUE_NAME, UNIQUE_NAME_TYPE, Value};

/// `NV_ENCODE_XDR`, `<sys/nvpair.h>`.
const XDR: u8 = 1;

/// The byte order the header names, the host's: 1 for little-endian, as
/// every machine atomos builds for is. XDR itself is big-endian; libnvpair
/// does not read this byte back for it.
const LITTLE_ENDIAN: u8 = 1;

/// `NV_VERSION`, `<sys/nvpair.h>`.
const VERSION: i32 = 0;

/// How deep lists may nest, as libnvpair outside the kernel allows them
/// (`nvpair_max_recursion`).
pub const DEEPEST: usize = 100;

/// `sizeof (nvpair_t)`: what a pair takes in memory before its name.
const PAIR_HEAD: usize = 16;

/// `sizeof (nvlist_t)`: what an embedded list takes in memory.
const LIST_HEAD: usize = 24;

atomos_error::error! {
    /// Why bytes are not a packed list.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// The bytes end at `at`, before what they began.
        #[error("the packed list ends at byte {at}, in the middle of {what}")]
        Short {
            /// Where the bytes end.
            at: usize,
            /// What was being read.
            what: &'static str,
        },
        /// The header names another encoding than XDR.
        #[error("the packed list is in encoding {0}, not XDR (1)")]
        Encoding(u8),
        /// The header's byte order and reserved bytes are not what libnvpair
        /// writes on this machine: little-endian (1), then two noughts.
        #[error("the packed list's header says {0:?} after its encoding, not [1, 0, 0]")]
        Header([u8; 3]),
        /// A list says another version than `NV_VERSION`.
        #[error("a list at byte {at} is of version {version}, not 0")]
        Version {
            /// Where the list begins.
            at: usize,
            /// What it says.
            version: i32,
        },
        /// A list's flags say more than the two libnvpair knows.
        #[error(
            "a list at byte {at} has the flags {flags:#x}, beyond NV_UNIQUE_NAME and NV_UNIQUE_NAME_TYPE"
        )]
        Flags {
            /// Where the list begins.
            at: usize,
            /// What it says.
            flags: u32,
        },
        /// A pair's type is none of `data_type_t`.
        #[error("the pair {name:?} has the type {number}, which is none of data_type_t")]
        Kind {
            /// The pair.
            name: String,
            /// Its type's number.
            number: i32,
        },
        /// A pair's number of elements is not one its type takes, or an
        /// array's count is not its number of elements.
        #[error("the pair {name:?} of type {kind:?} has {elements} element(s)")]
        Elements {
            /// The pair.
            name: String,
            /// Its type.
            kind: Kind,
            /// What it says.
            elements: i64,
        },
        /// A pair's size in memory is not what its name and value take.
        #[error(
            "the pair {name:?} says it takes {said} bytes unpacked; its name and value take {takes}"
        )]
        Size {
            /// The pair.
            name: String,
            /// What it says.
            said: i64,
            /// What it takes.
            takes: usize,
        },
        /// A pair's size in the stream is not the one libnvpair writes for its
        /// name and value (`nvs_xdr_nvp_size`), or the list's end says a size:
        /// libnvpair's decoder passes the word over, and this reader, held to
        /// what libnvpair writes, does not.
        #[error("the pair at byte {at} says it takes {said} bytes packed; libnvpair writes {takes}")]
        Streamed {
            /// Where the pair begins.
            at: usize,
            /// What it says.
            said: i64,
            /// What libnvpair writes: nought at the list's end.
            takes: usize,
        },
        /// Padding XDR writes as noughts is not.
        #[error("the padding at byte {at} is not noughts")]
        Padding {
            /// Where the padding begins.
            at: usize,
        },
        /// A name or string is not UTF-8, or holds a NUL.
        #[error("the text at byte {at} is not UTF-8 without a NUL")]
        Text {
            /// Where the text begins.
            at: usize,
        },
        /// A number does not fit the type it is read as: a boolean that is
        /// neither 0 nor 1, a byte or a short beyond its range.
        #[error("the value {value} at byte {at} does not fit a {kind:?}")]
        Range {
            /// Where the value is.
            at: usize,
            /// What it is.
            value: i64,
            /// What it is read as.
            kind: Kind,
        },
        /// Lists nest deeper than libnvpair allows.
        #[error("lists nest deeper than {DEEPEST} at byte {at}")]
        Deep {
            /// Where the list that is too deep begins.
            at: usize,
        },
        /// A list whose names are held once holds one twice.
        #[error("the name {name:?} is held twice in a list whose names are held once")]
        Twice {
            /// The name.
            name: String,
        },
        /// Bytes follow the list that are not noughts.
        #[error("{0} byte(s) follow the packed list, not all of them noughts")]
        Trailing(usize),
    }
}

/// The list `bytes` hold, packed in XDR as `nvlist_pack(3)` packs it.
///
/// Noughts may follow the list: libnvpair packs into the size
/// `nvlist_size(3)` answers, which counts the count word of an array of no
/// element that the packing then does not write (`nvs_xdr_nvp_size`
/// against `nvs_xdr_nvp_op`), and leaves the rest of the buffer as it was
/// -- measured against libnvpair 2.4.5, four noughts after a list holding
/// one empty array.
///
/// # Errors
///
/// [`Malformed`], saying where and why the bytes are no such list.
pub fn read(bytes: &[u8]) -> Result<NvList, Malformed> {
    let mut reader = Reader { bytes, at: 0 };
    let header = reader.take(4, "the header")?;
    if header[0] != XDR {
        return Err(Malformed::Encoding(header[0]));
    }
    if header[1..] != [LITTLE_ENDIAN, 0, 0] {
        return Err(Malformed::Header([header[1], header[2], header[3]]));
    }
    let list = reader.list(0)?;
    let left = &bytes[reader.at..];
    if left.iter().all(|byte| *byte == 0) {
        Ok(list)
    } else {
        Err(Malformed::Trailing(left.len()))
    }
}

atomos_error::error! {
    /// Why a list cannot be packed.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unencodable {
        /// A name or a string holds a NUL, which C reads as its end.
        #[error("{0:?} holds a NUL")]
        Nul(String),
        /// Lists nest deeper than libnvpair allows.
        #[error("lists nest deeper than {DEEPEST}")]
        Deep,
        /// A pair, or the list, is larger than `INT32_MAX` bytes.
        #[error("the pair {0:?} is larger than libnvpair packs")]
        Large(String),
    }
}

impl NvList {
    /// The list packed in XDR, as `nvlist_pack(3)` packs it with
    /// `NV_ENCODE_XDR`, byte for byte.
    ///
    /// # Errors
    ///
    /// [`Unencodable`], for a name or string with a NUL, lists nested
    /// deeper than [`DEEPEST`], or a pair larger than `INT32_MAX` bytes.
    pub fn encoded(&self) -> Result<Vec<u8>, Unencodable> {
        let mut out = vec![XDR, LITTLE_ENDIAN, 0, 0];
        write_list(&mut out, self, 0)?;
        Ok(out)
    }
}

/// `list` written to `out`, `depth` lists deep. Its depth is held by
/// [`streamed`], which counts each pair, the lists it holds with it, before
/// the pair is written.
fn write_list(out: &mut Vec<u8>, list: &NvList, depth: usize) -> Result<(), Unencodable> {
    put_i32(out, VERSION);
    put_u32(out, list.flags);
    for (name, value) in &list.pairs {
        no_nul(name)?;
        let (streamed, unpacked) =
            sizes(name, streamed(name, value, depth)?, unpacked(name, value))?;
        put_i32(out, streamed);
        put_i32(out, unpacked);
        put_string(out, name);
        put_i32(out, value.kind().number());
        put_i32(out, elements(value, name)?);
        write_value(out, value, depth)?;
    }
    put_i32(out, 0);
    put_i32(out, 0);
    Ok(())
}

/// The number of elements a pair of `value` says, `nvp_value_elem`.
fn elements(value: &Value, name: &str) -> Result<i32, Unencodable> {
    let count = match value {
        Value::Boolean => 0,
        Value::BooleanArray(values) => values.len(),
        Value::ByteArray(values) | Value::Uint8Array(values) => values.len(),
        Value::Int8Array(values) => values.len(),
        Value::Int16Array(values) => values.len(),
        Value::Uint16Array(values) => values.len(),
        Value::Int32Array(values) => values.len(),
        Value::Uint32Array(values) => values.len(),
        Value::Int64Array(values) => values.len(),
        Value::Uint64Array(values) => values.len(),
        Value::StringArray(values) => values.len(),
        Value::NvListArray(values) => values.len(),
        _ => 1,
    };
    i32::try_from(count).map_err(|_| Unencodable::Large(name.to_owned()))
}

/// `value` written to `out`, in a list `depth` deep.
fn write_value(out: &mut Vec<u8>, value: &Value, depth: usize) -> Result<(), Unencodable> {
    match value {
        Value::Boolean => {}
        Value::BooleanValue(value) => put_i32(out, i32::from(*value)),
        Value::Byte(value) | Value::Uint8(value) => put_i32(out, i32::from(value.cast_signed())),
        Value::Int8(value) => put_i32(out, i32::from(*value)),
        Value::Int16(value) => put_i32(out, i32::from(*value)),
        Value::Uint16(value) => put_u32(out, u32::from(*value)),
        Value::Int32(value) => put_i32(out, *value),
        Value::Uint32(value) => put_u32(out, *value),
        Value::Int64(value) | Value::Hrtime(value) => out.extend_from_slice(&value.to_be_bytes()),
        Value::Uint64(value) => out.extend_from_slice(&value.to_be_bytes()),
        Value::Double(value) => out.extend_from_slice(&value.to_bits().to_be_bytes()),
        Value::String(value) => {
            no_nul(value)?;
            put_string(out, value);
        }
        Value::ByteArray(values) => {
            out.extend_from_slice(values);
            pad(out, values.len());
        }
        Value::BooleanArray(values) => array(out, values, |out, value| {
            put_i32(out, i32::from(*value));
        }),
        Value::Int8Array(values) => array(out, values, |out, value| {
            put_i32(out, i32::from(*value));
        }),
        Value::Uint8Array(values) => array(out, values, |out, value| {
            put_i32(out, i32::from(value.cast_signed()));
        }),
        Value::Int16Array(values) => array(out, values, |out, value| {
            put_i32(out, i32::from(*value));
        }),
        Value::Uint16Array(values) => array(out, values, |out, value| {
            put_u32(out, u32::from(*value));
        }),
        Value::Int32Array(values) => array(out, values, |out, value| put_i32(out, *value)),
        Value::Uint32Array(values) => array(out, values, |out, value| put_u32(out, *value)),
        Value::Int64Array(values) => array(out, values, |out, value| {
            out.extend_from_slice(&value.to_be_bytes());
        }),
        Value::Uint64Array(values) => array(out, values, |out, value| {
            out.extend_from_slice(&value.to_be_bytes());
        }),
        Value::StringArray(values) => {
            for value in values {
                no_nul(value)?;
                put_string(out, value);
            }
        }
        Value::NvList(list) => write_list(out, list, depth + 1)?,
        Value::NvListArray(lists) => {
            for list in lists {
                write_list(out, list, depth + 1)?;
            }
        }
    }
    Ok(())
}

/// An array written as `xdr_array` writes it -- its count, then each
/// element by `each` -- or nothing at all where it is empty, as libnvpair
/// writes no value for a pair of no element.
fn array<T>(out: &mut Vec<u8>, values: &[T], each: impl Fn(&mut Vec<u8>, &T)) {
    if values.is_empty() {
        return;
    }
    put_u32(out, u32::try_from(values.len()).unwrap_or(u32::MAX));
    for value in values {
        each(out, value);
    }
}

/// `text`, refused where it holds a NUL.
fn no_nul(text: &str) -> Result<(), Unencodable> {
    if text.contains('\0') {
        return Err(Unencodable::Nul(text.to_owned()));
    }
    Ok(())
}

/// `value` rounded up to a multiple of four, `NV_ALIGN4`.
fn align4(value: usize) -> usize {
    value.div_ceil(4) * 4
}

/// `value` rounded up to a multiple of eight, `NV_ALIGN`.
fn align8(value: usize) -> usize {
    value.div_ceil(8) * 8
}

/// What a pair of `name` and `value` takes in the stream, as
/// `nvs_xdr_nvp_size` counts it: its sizes, name, type and number of
/// elements, then its value -- counting the count word of an array of no
/// element, which is not written, as libnvpair counts it.
fn streamed(name: &str, value: &Value, depth: usize) -> Result<usize, Unencodable> {
    let head = 4 + 4 + 4 + align4(name.len()) + 4 + 4;
    let strings = |values: &[String]| values.iter().map(|one| 4 + align4(one.len())).sum();
    let body = match value {
        Value::Boolean => 0,
        Value::BooleanValue(_)
        | Value::Byte(_)
        | Value::Int8(_)
        | Value::Uint8(_)
        | Value::Int16(_)
        | Value::Uint16(_)
        | Value::Int32(_)
        | Value::Uint32(_) => 4,
        Value::Int64(_) | Value::Uint64(_) | Value::Hrtime(_) | Value::Double(_) => 8,
        Value::String(value) => 4 + align4(value.len()),
        Value::ByteArray(values) => align4(values.len()),
        Value::BooleanArray(values) => 4 + 4 * values.len(),
        Value::Int8Array(values) => 4 + 4 * values.len(),
        Value::Uint8Array(values) => 4 + 4 * values.len(),
        Value::Int16Array(values) => 4 + 4 * values.len(),
        Value::Uint16Array(values) => 4 + 4 * values.len(),
        Value::Int32Array(values) => 4 + 4 * values.len(),
        Value::Uint32Array(values) => 4 + 4 * values.len(),
        Value::Int64Array(values) => 4 + 8 * values.len(),
        Value::Uint64Array(values) => 4 + 8 * values.len(),
        Value::StringArray(values) => strings(values),
        Value::NvList(list) => list_streamed(list, depth + 1)?,
        Value::NvListArray(lists) => lists
            .iter()
            .map(|list| list_streamed(list, depth + 1))
            .sum::<Result<usize, Unencodable>>()?,
    };
    Ok(head + body)
}

/// The sizes of the pair `name` as the stream says them, what it takes in
/// the stream and unpacked, each at most `INT32_MAX`.
fn sizes(name: &str, streamed: usize, unpacked: usize) -> Result<(i32, i32), Unencodable> {
    match (i32::try_from(streamed), i32::try_from(unpacked)) {
        (Ok(streamed), Ok(unpacked)) => Ok((streamed, unpacked)),
        _ => Err(Unencodable::Large(name.to_owned())),
    }
}

/// What a list takes in the stream: its version and flags, its end, and
/// its pairs.
fn list_streamed(list: &NvList, depth: usize) -> Result<usize, Unencodable> {
    if depth > DEEPEST {
        return Err(Unencodable::Deep);
    }
    list.pairs
        .iter()
        .map(|(name, value)| streamed(name, value, depth))
        .sum::<Result<usize, Unencodable>>()
        .map(|pairs| 2 * 4 + 8 + pairs)
}

/// What a pair of `name` and `value` takes unpacked, `NVP_SIZE_CALC`: its
/// head and name, its value, each to a multiple of eight.
fn unpacked(name: &str, value: &Value) -> usize {
    let strings = |values: &[String]| {
        8 * values.len() + values.iter().map(|one| one.len() + 1).sum::<usize>()
    };
    let size = match value {
        Value::Boolean => 0,
        Value::Byte(_) | Value::Int8(_) | Value::Uint8(_) => 1,
        Value::Int16(_) | Value::Uint16(_) => 2,
        Value::BooleanValue(_) | Value::Int32(_) | Value::Uint32(_) => 4,
        Value::Int64(_) | Value::Uint64(_) | Value::Hrtime(_) | Value::Double(_) => 8,
        Value::String(value) => value.len() + 1,
        Value::ByteArray(values) | Value::Uint8Array(values) => values.len(),
        Value::Int8Array(values) => values.len(),
        Value::Int16Array(values) => 2 * values.len(),
        Value::Uint16Array(values) => 2 * values.len(),
        Value::BooleanArray(values) => 4 * values.len(),
        Value::Int32Array(values) => 4 * values.len(),
        Value::Uint32Array(values) => 4 * values.len(),
        Value::Int64Array(values) => 8 * values.len(),
        Value::Uint64Array(values) => 8 * values.len(),
        Value::StringArray(values) => strings(values),
        Value::NvList(_) => LIST_HEAD,
        Value::NvListArray(lists) => (8 + LIST_HEAD) * lists.len(),
    };
    align8(PAIR_HEAD + name.len() + 1) + align8(size)
}

/// A signed word, big-endian.
fn put_i32(out: &mut Vec<u8>, value: i32) {
    out.extend_from_slice(&value.to_be_bytes());
}

/// An unsigned word, big-endian.
fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

/// A string as `xdr_string` writes it: its length, its bytes, its padding.
fn put_string(out: &mut Vec<u8>, text: &str) {
    put_u32(out, u32::try_from(text.len()).unwrap_or(u32::MAX));
    out.extend_from_slice(text.as_bytes());
    pad(out, text.len());
}

/// The noughts that bring `written` bytes to a multiple of four.
fn pad(out: &mut Vec<u8>, written: usize) {
    out.resize(out.len() + align4(written) - written, 0);
}

/// Where the reading is in the bytes.
struct Reader<'a> {
    /// The bytes.
    bytes: &'a [u8],
    /// Where the next read begins.
    at: usize,
}

impl<'a> Reader<'a> {
    /// The next `count` bytes.
    fn take(&mut self, count: usize, what: &'static str) -> Result<&'a [u8], Malformed> {
        let end = self
            .at
            .checked_add(count)
            .filter(|end| *end <= self.bytes.len())
            .ok_or(Malformed::Short {
                at: self.bytes.len(),
                what,
            })?;
        let taken = &self.bytes[self.at..end];
        self.at = end;
        Ok(taken)
    }

    /// The next four bytes, as `N` of them.
    fn word(&mut self, what: &'static str) -> Result<[u8; 4], Malformed> {
        let taken = self.take(4, what)?;
        Ok([taken[0], taken[1], taken[2], taken[3]])
    }

    /// A signed word.
    fn int(&mut self, what: &'static str) -> Result<i32, Malformed> {
        self.word(what).map(i32::from_be_bytes)
    }

    /// An unsigned word.
    fn uint(&mut self, what: &'static str) -> Result<u32, Malformed> {
        self.word(what).map(u32::from_be_bytes)
    }

    /// Eight bytes.
    fn hyper(&mut self, what: &'static str) -> Result<[u8; 8], Malformed> {
        let taken = self.take(8, what)?;
        let mut eight = [0; 8];
        eight.copy_from_slice(taken);
        Ok(eight)
    }

    /// A word that holds a number of the range `low..=high`, read as
    /// `kind`.
    fn ranged(&mut self, low: i64, high: i64, kind: Kind) -> Result<i64, Malformed> {
        let at = self.at;
        let value = i64::from(self.int("a value")?);
        if !(low..=high).contains(&value) {
            return Err(Malformed::Range { at, value, kind });
        }
        Ok(value)
    }

    /// `length` bytes of padding, which XDR writes as noughts.
    fn padding(&mut self, length: usize, what: &'static str) -> Result<(), Malformed> {
        let at = self.at;
        if self.take(length, what)?.iter().all(|byte| *byte == 0) {
            Ok(())
        } else {
            Err(Malformed::Padding { at })
        }
    }

    /// A string as `xdr_string` writes it.
    fn string(&mut self) -> Result<String, Malformed> {
        let length = usize::try_from(self.uint("a string's length")?).unwrap_or(usize::MAX);
        let at = self.at;
        let bytes = self.take(length, "a string")?;
        self.padding(align4(length) - length, "a string's padding")?;
        match std::str::from_utf8(bytes) {
            Ok(text) if !text.contains('\0') => Ok(text.to_owned()),
            _ => Err(Malformed::Text { at }),
        }
    }

    /// A list, `depth` lists deep.
    fn list(&mut self, depth: usize) -> Result<NvList, Malformed> {
        let at = self.at;
        if depth > DEEPEST {
            return Err(Malformed::Deep { at });
        }
        let version = self.int("a list's version")?;
        if version != VERSION {
            return Err(Malformed::Version { at, version });
        }
        let flags = self.uint("a list's flags")?;
        if flags & !(UNIQUE_NAME | UNIQUE_NAME_TYPE) != 0 {
            return Err(Malformed::Flags { at, flags });
        }
        let mut list = NvList::with_flags(flags);
        loop {
            let begins = self.at;
            let packed = self.int("a pair's size")?;
            let said = self.int("a pair's size unpacked")?;
            if said == 0 {
                if packed != 0 {
                    return Err(Malformed::Streamed {
                        at: begins,
                        said: i64::from(packed),
                        takes: 0,
                    });
                }
                return Ok(list);
            }
            let name = self.string()?;
            let number = self.int("a pair's type")?;
            let kind = Kind::of(number).ok_or_else(|| Malformed::Kind {
                name: name.clone(),
                number,
            })?;
            let elements = self.int("a pair's elements")?;
            let value = self.value(&name, kind, elements, depth)?;
            let writes = streamed(&name, &value, depth).unwrap_or(0);
            if usize::try_from(packed).ok() != Some(writes) {
                return Err(Malformed::Streamed {
                    at: begins,
                    said: i64::from(packed),
                    takes: writes,
                });
            }
            let takes = unpacked(&name, &value);
            if usize::try_from(said).ok() != Some(takes) {
                return Err(Malformed::Size {
                    name,
                    said: i64::from(said),
                    takes,
                });
            }
            let twice = list.pairs.iter().any(|(held, other)| {
                held == &name
                    && (flags & UNIQUE_NAME != 0
                        || (flags & UNIQUE_NAME_TYPE != 0 && other.kind() == kind))
            });
            if twice {
                return Err(Malformed::Twice { name });
            }
            list.pairs.push((name, value));
        }
    }

    /// The value of the pair `name`, of `kind` and `elements` elements.
    fn value(
        &mut self,
        name: &str,
        kind: Kind,
        elements: i32,
        depth: usize,
    ) -> Result<Value, Malformed> {
        let wrong = || Malformed::Elements {
            name: name.to_owned(),
            kind,
            elements: i64::from(elements),
        };
        let count = usize::try_from(elements).map_err(|_| wrong())?;
        let single = matches!(
            kind,
            Kind::BooleanValue
                | Kind::Byte
                | Kind::Int8
                | Kind::Uint8
                | Kind::Int16
                | Kind::Uint16
                | Kind::Int32
                | Kind::Uint32
                | Kind::Int64
                | Kind::Uint64
                | Kind::Hrtime
                | Kind::Double
                | Kind::String
                | Kind::NvList
        );
        if (single && count != 1) || (kind == Kind::Boolean && count != 0) {
            return Err(wrong());
        }
        // Every element takes four bytes of the stream at least: a count
        // beyond what is left is refused before anything is allocated.
        if count > (self.bytes.len() - self.at) / 4 + 1 && kind != Kind::ByteArray {
            return Err(Malformed::Short {
                at: self.bytes.len(),
                what: "an array",
            });
        }
        let byte = |reader: &mut Self| reader.ranged(-128, 127, kind);
        let unsigned = |value: i64| narrow::<i8>(value).cast_unsigned();
        Ok(match kind {
            Kind::Boolean => Value::Boolean,
            Kind::BooleanValue => Value::BooleanValue(self.ranged(0, 1, kind)? == 1),
            Kind::Byte => Value::Byte(unsigned(byte(self)?)),
            Kind::Uint8 => Value::Uint8(unsigned(byte(self)?)),
            Kind::Int8 => Value::Int8(narrow(byte(self)?)),
            Kind::Int16 => Value::Int16(narrow(self.ranged(-32768, 32767, kind)?)),
            Kind::Uint16 => Value::Uint16(narrow(self.ranged(0, 65535, kind)?)),
            Kind::Int32 => Value::Int32(self.int("a value")?),
            Kind::Uint32 => Value::Uint32(self.uint("a value")?),
            Kind::Int64 => Value::Int64(i64::from_be_bytes(self.hyper("a value")?)),
            Kind::Uint64 => Value::Uint64(u64::from_be_bytes(self.hyper("a value")?)),
            Kind::Hrtime => Value::Hrtime(i64::from_be_bytes(self.hyper("a value")?)),
            Kind::Double => {
                Value::Double(f64::from_bits(u64::from_be_bytes(self.hyper("a value")?)))
            }
            Kind::String => Value::String(self.string()?),
            Kind::NvList => Value::NvList(self.list(depth + 1)?),
            Kind::ByteArray => {
                let bytes = self.take(count, "an array of bytes")?.to_vec();
                self.padding(align4(count) - count, "an array's padding")?;
                Value::ByteArray(bytes)
            }
            Kind::BooleanArray => Value::BooleanArray(self.counted(count, wrong, |reader| {
                reader.ranged(0, 1, kind).map(|value| value == 1)
            })?),
            Kind::Int8Array => {
                Value::Int8Array(self.counted(count, wrong, |reader| byte(reader).map(narrow))?)
            }
            Kind::Uint8Array => {
                Value::Uint8Array(self.counted(count, wrong, |reader| byte(reader).map(unsigned))?)
            }
            Kind::Int16Array => Value::Int16Array(self.counted(count, wrong, |reader| {
                reader.ranged(-32768, 32767, kind).map(narrow)
            })?),
            Kind::Uint16Array => Value::Uint16Array(self.counted(count, wrong, |reader| {
                reader.ranged(0, 65535, kind).map(narrow)
            })?),
            Kind::Int32Array => {
                Value::Int32Array(self.counted(count, wrong, |reader| reader.int("a value"))?)
            }
            Kind::Uint32Array => {
                Value::Uint32Array(self.counted(count, wrong, |reader| reader.uint("a value"))?)
            }
            Kind::Int64Array => Value::Int64Array(self.counted(count, wrong, |reader| {
                reader.hyper("a value").map(i64::from_be_bytes)
            })?),
            Kind::Uint64Array => Value::Uint64Array(self.counted(count, wrong, |reader| {
                reader.hyper("a value").map(u64::from_be_bytes)
            })?),
            Kind::StringArray => Value::StringArray(
                (0..count)
                    .map(|_| self.string())
                    .collect::<Result<_, _>>()?,
            ),
            Kind::NvListArray => Value::NvListArray(
                (0..count)
                    .map(|_| self.list(depth + 1))
                    .collect::<Result<_, _>>()?,
            ),
        })
    }

    /// An array as `xdr_array` writes it, its count first, which must be
    /// `count`, then each element by `each`; nothing where `count` is 0.
    fn counted<T>(
        &mut self,
        count: usize,
        wrong: impl Fn() -> Malformed,
        each: impl Fn(&mut Self) -> Result<T, Malformed>,
    ) -> Result<Vec<T>, Malformed> {
        if count == 0 {
            return Ok(Vec::new());
        }
        let said = usize::try_from(self.uint("an array's count")?).unwrap_or(usize::MAX);
        if said != count {
            return Err(wrong());
        }
        (0..count).map(|_| each(self)).collect()
    }
}

/// `value`, which [`Reader::ranged`] held to `T`'s range, as a `T`.
fn narrow<T: TryFrom<i64> + Default>(value: i64) -> T {
    T::try_from(value).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{Just, Strategy, any, prop, prop_oneof, proptest};

    use super::super::{Kind, NvList, UNIQUE_NAME_TYPE, Value};
    use super::{DEEPEST, Malformed, Unencodable, read, sizes};

    /// The bytes of `words`, each big-endian.
    fn words(words: &[i32]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_be_bytes()).collect()
    }

    /// The stream of a list of one `uint64` pair `ab` of 7, as libnvpair
    /// 2.4.5 packs it (`nvs_xdr_nvp_op`), word by word.
    fn one_uint64() -> Vec<u8> {
        let mut bytes = vec![1, 1, 0, 0];
        bytes.extend(words(&[0, 1]));
        // Sizes: in the stream 4+4+4+4+4+4 and 8 of value; unpacked
        // NV_ALIGN(16 + 3) + 8.
        bytes.extend(words(&[32, 32, 2]));
        bytes.extend(b"ab\0\0");
        bytes.extend(words(&[8, 1, 0, 7, 0, 0]));
        bytes
    }

    /// Verifies: REQ-ZFS-1. Technique: specification-based, the stream
    /// written word by word from `nvs_xdr_nvp_op` and `nvs_xdr_nvp_size`.
    /// Oracle: specification (`module/nvpair/nvpair.c`, OpenZFS 2.4.5).
    #[test]
    fn a_list_of_one_number_is_packed_as_libnvpair_packs_it() {
        let list = NvList::new().with("ab", Value::Uint64(7));
        assert_eq!(list.encoded(), Ok(one_uint64()));
        assert_eq!(read(&one_uint64()), Ok(list));
    }

    /// Verifies: REQ-ZFS-1. Technique: boundary values of the narrow
    /// types, each sign-extended or zero-extended as `xdr_char`,
    /// `xdr_short` and `xdr_u_short` write it, and the count word an empty
    /// array does not write but `nvs_xdr_nvp_size` counts. Oracle:
    /// specification.
    #[test]
    fn narrow_numbers_take_a_word_and_an_empty_array_takes_none() {
        let list = NvList::new()
            .with("b", Value::Byte(0xff))
            .with("s", Value::Uint16(0xffff))
            .with("e", Value::Uint64Array(Vec::new()));
        let mut bytes = vec![1, 1, 0, 0];
        bytes.extend(words(&[0, 1]));
        // Unpacked: NV_ALIGN(16 + 2) and a byte or a short, to eight.
        bytes.extend(words(&[28, 32, 1]));
        bytes.extend(b"b\0\0\0");
        bytes.extend(words(&[2, 1, -1]));
        bytes.extend(words(&[28, 32, 1]));
        bytes.extend(b"s\0\0\0");
        bytes.extend(words(&[4, 1, 0xffff]));
        bytes.extend(words(&[28, 24, 1]));
        bytes.extend(b"e\0\0\0");
        bytes.extend(words(&[16, 0, 0, 0]));
        assert_eq!(list.encoded(), Ok(bytes.clone()));
        assert_eq!(read(&bytes), Ok(list));
    }

    /// Verifies: REQ-ZFS-1. Technique: error guessing, one malformation of
    /// each kind the reader names. Oracle: specification.
    #[test]
    fn each_malformation_is_named_where_it_is() {
        let good = one_uint64();
        assert_eq!(
            read(&good[..30]),
            Err(Malformed::Short {
                at: 30,
                what: "a pair's type"
            })
        );
        let mut native = good.clone();
        native[0] = 0;
        assert_eq!(read(&native), Err(Malformed::Encoding(0)));
        let mut big = good.clone();
        big[1] = 0;
        assert_eq!(read(&big), Err(Malformed::Header([0, 0, 0])));
        let mut reserved = good.clone();
        reserved[3] = 7;
        assert_eq!(read(&reserved), Err(Malformed::Header([1, 0, 7])));
        let mut version = good.clone();
        version[7] = 1;
        assert_eq!(
            read(&version),
            Err(Malformed::Version { at: 4, version: 1 })
        );
        let mut flags = good.clone();
        flags[11] = 4;
        assert_eq!(read(&flags), Err(Malformed::Flags { at: 4, flags: 4 }));
        let mut kind = good.clone();
        kind[31] = 99;
        assert_eq!(
            read(&kind),
            Err(Malformed::Kind {
                name: "ab".to_owned(),
                number: 99
            })
        );
        let mut elements = good.clone();
        elements[35] = 2;
        assert!(matches!(read(&elements), Err(Malformed::Elements { .. })));
        let mut size = good.clone();
        size[19] = 40;
        assert_eq!(
            read(&size),
            Err(Malformed::Size {
                name: "ab".to_owned(),
                said: 40,
                takes: 32
            })
        );
        // The size in the stream, which libnvpair's decoder passes over,
        // held to what it writes -- a pair's and the end's.
        let mut packed = good.clone();
        packed[15] = 36;
        assert_eq!(
            read(&packed),
            Err(Malformed::Streamed {
                at: 12,
                said: 36,
                takes: 32
            })
        );
        let mut end = good.clone();
        end[47] = 1;
        assert_eq!(
            read(&end),
            Err(Malformed::Streamed {
                at: 44,
                said: 1,
                takes: 0
            })
        );
        let mut padding = good.clone();
        padding[27] = b'c';
        assert_eq!(read(&padding), Err(Malformed::Padding { at: 26 }));
        let mut text = good.clone();
        text[24] = 0xff;
        assert_eq!(read(&text), Err(Malformed::Text { at: 24 }));
        let mut trailing = good.clone();
        trailing.extend([0, 0, 0, 0]);
        assert_eq!(read(&trailing), read(&good));
        trailing.push(1);
        assert_eq!(read(&trailing), Err(Malformed::Trailing(5)));
    }

    /// Verifies: REQ-ZFS-1. Technique: boundary values of a boolean and of
    /// a byte. Oracle: specification (`i_validate_nvpair_value`).
    /// Verifies: REQ-ZFS-1. Technique: example, a round trip over every
    /// type, each array with values and empty. Oracle: the reader is the
    /// writer's inverse.
    #[test]
    fn every_type_is_packed_and_read_back_as_it_was() {
        let inner = NvList::new().with("pool", Value::String("data".to_owned()));
        let every = [
            Value::Boolean,
            Value::BooleanValue(true),
            Value::Byte(0xab),
            Value::Int8(-8),
            Value::Uint8(8),
            Value::Int16(-16),
            Value::Uint16(16),
            Value::Int32(-32),
            Value::Uint32(32),
            Value::Int64(-64),
            Value::Uint64(64),
            Value::Hrtime(1_000),
            Value::Double(1.5),
            Value::String("text".to_owned()),
            Value::BooleanArray(vec![true, false]),
            Value::ByteArray(vec![1, 2, 3]),
            Value::Int8Array(vec![-1, 1]),
            Value::Uint8Array(vec![1, 255]),
            Value::Int16Array(vec![-1, 1]),
            Value::Uint16Array(vec![1, 65_535]),
            Value::Int32Array(vec![-1, 1]),
            Value::Uint32Array(vec![1, u32::MAX]),
            Value::Int64Array(vec![-1, i64::MAX]),
            Value::Uint64Array(vec![1, u64::MAX]),
            Value::StringArray(vec!["a".to_owned(), "bcde".to_owned()]),
            Value::NvList(inner.clone()),
            Value::NvListArray(vec![inner.clone(), NvList::new()]),
            Value::StringArray(Vec::new()),
            Value::NvListArray(Vec::new()),
            Value::Uint64Array(Vec::new()),
        ];
        for (index, value) in every.into_iter().enumerate() {
            let list = NvList::new()
                .with(&format!("v{index}"), value)
                .with("after", Value::Uint64(7));
            let bytes = list.encoded().expect("encoded");
            assert_eq!(read(&bytes), Ok(list), "value {index}");
        }
    }

    #[test]
    fn a_word_beyond_its_type_s_range_is_refused() {
        for (kind, value) in [
            (Kind::BooleanValue, 2),
            (Kind::Byte, 128),
            (Kind::Uint16, -1),
        ] {
            let mut bytes = vec![1, 1, 0, 0];
            bytes.extend(words(&[0, 1, 28, 24, 1]));
            bytes.extend(b"v\0\0\0");
            bytes.extend(words(&[kind.number(), 1, value]));
            assert_eq!(
                read(&bytes),
                Err(Malformed::Range {
                    at: 36,
                    value: i64::from(value),
                    kind
                }),
                "{kind:?}"
            );
        }
    }

    /// Verifies: REQ-ZFS-1. Technique: boundary values of the nesting, at
    /// libnvpair's limit and one past it. Oracle: specification
    /// (`nvpair_max_recursion`).
    #[test]
    fn lists_nest_as_deep_as_libnvpair_allows_and_no_deeper() {
        let nested = |depth: usize| {
            (0..depth).fold(NvList::new(), |inner, _| {
                NvList::new().with("n", Value::NvList(inner))
            })
        };
        let deepest = nested(DEEPEST);
        let bytes = deepest.encoded();
        assert_eq!(bytes.as_ref().map(|bytes| read(bytes)), Ok(Ok(deepest)));
        assert_eq!(nested(DEEPEST + 1).encoded(), Err(Unencodable::Deep));
        let in_an_array = NvList::new().with("a", Value::NvListArray(vec![nested(DEEPEST)]));
        assert_eq!(in_an_array.encoded(), Err(Unencodable::Deep));
        let mut deeper = bytes.unwrap_or_default();
        // One more list around the outermost: its head, then the old list
        // as its one pair's value, then its end.
        let mut wrapped = vec![1, 1, 0, 0];
        wrapped.extend(words(&[0, 1, 0, 48, 1]));
        wrapped.extend(b"n\0\0\0");
        wrapped.extend(words(&[19, 1]));
        wrapped.extend(deeper.split_off(4));
        wrapped.extend(words(&[0, 0]));
        assert!(matches!(read(&wrapped), Err(Malformed::Deep { .. })));
    }

    /// Verifies: REQ-ZFS-1. Technique: error guessing, each array's
    /// elements malformed in turn, and boundary values of a pair's sizes.
    /// Oracle: specification (`nvs_xdr_nvp_op`, `INT32_MAX`).
    #[test]
    fn each_malformed_array_is_named_and_no_size_beyond_a_word_is_packed() {
        let packed = |value: Value| NvList::new().with("ab", value).encoded().expect("encoded");
        // The kind at bytes 28 to 31, the number of elements at 32 to 35,
        // the array from 36 on.
        let mut beyond = packed(Value::Uint64Array(vec![1]));
        beyond[32..36].copy_from_slice(&1000_u32.to_be_bytes());
        assert_eq!(
            read(&beyond),
            Err(Malformed::Short {
                at: beyond.len(),
                what: "an array"
            })
        );
        let mut counted = packed(Value::Int32Array(vec![1, 2]));
        counted[39] = 3;
        assert!(matches!(read(&counted), Err(Malformed::Elements { .. })));
        let mut text = packed(Value::StringArray(vec!["ab".to_owned()]));
        text[40] = 0xff;
        assert_eq!(read(&text), Err(Malformed::Text { at: 40 }));
        let mut version = packed(Value::NvListArray(vec![NvList::new()]));
        version[39] = 1;
        assert!(matches!(read(&version), Err(Malformed::Version { .. })));
        let word = usize::try_from(i32::MAX).expect("a word");
        assert_eq!(sizes("ab", word, 8), Ok((i32::MAX, 8)));
        for (streamed, unpacked) in [(word + 1, 8), (8, word + 1)] {
            assert_eq!(
                sizes("ab", streamed, unpacked),
                Err(Unencodable::Large("ab".to_owned()))
            );
        }
    }

    /// Verifies: REQ-ZFS-1. Technique: error guessing, a NUL in a name and
    /// a name held twice. Oracle: specification.
    #[test]
    fn a_nul_cannot_be_packed_and_a_name_held_twice_cannot_be_read() {
        assert_eq!(
            NvList::new().with("a\0b", Value::Boolean).encoded(),
            Err(Unencodable::Nul("a\0b".to_owned()))
        );
        assert_eq!(
            NvList::new()
                .with("a", Value::String("x\0".to_owned()))
                .encoded(),
            Err(Unencodable::Nul("x\0".to_owned()))
        );
        let per_type = NvList::with_flags(UNIQUE_NAME_TYPE)
            .with("a", Value::Boolean)
            .with("a", Value::Uint64(1));
        let mut bytes = per_type.encoded().unwrap_or_default();
        assert_eq!(read(&bytes), Ok(per_type));
        // Flag the same stream as a list whose names are held once.
        bytes[11] = 1;
        assert_eq!(
            read(&bytes),
            Err(Malformed::Twice {
                name: "a".to_owned()
            })
        );
    }

    /// Any value, lists nested `depth` deep at most.
    fn value(depth: u32) -> impl Strategy<Value = Value> {
        let text = || "[a-z@/:._ -]{0,12}";
        let leaf = prop_oneof![
            Just(Value::Boolean),
            any::<bool>().prop_map(Value::BooleanValue),
            any::<u8>().prop_map(Value::Byte),
            any::<i8>().prop_map(Value::Int8),
            any::<u8>().prop_map(Value::Uint8),
            any::<i16>().prop_map(Value::Int16),
            any::<u16>().prop_map(Value::Uint16),
            any::<i32>().prop_map(Value::Int32),
            any::<u32>().prop_map(Value::Uint32),
            any::<i64>().prop_map(Value::Int64),
            any::<u64>().prop_map(Value::Uint64),
            any::<i64>().prop_map(Value::Hrtime),
            any::<i32>().prop_map(|value| Value::Double(f64::from(value) / 4.0)),
            text().prop_map(Value::String),
            prop::collection::vec(any::<bool>(), 0..4).prop_map(Value::BooleanArray),
            prop::collection::vec(any::<u8>(), 0..7).prop_map(Value::ByteArray),
            prop::collection::vec(any::<i8>(), 0..4).prop_map(Value::Int8Array),
            prop::collection::vec(any::<u8>(), 0..4).prop_map(Value::Uint8Array),
            prop::collection::vec(any::<i16>(), 0..4).prop_map(Value::Int16Array),
            prop::collection::vec(any::<u16>(), 0..4).prop_map(Value::Uint16Array),
            prop::collection::vec(any::<i32>(), 0..4).prop_map(Value::Int32Array),
            prop::collection::vec(any::<u32>(), 0..4).prop_map(Value::Uint32Array),
            prop::collection::vec(any::<i64>(), 0..4).prop_map(Value::Int64Array),
            prop::collection::vec(any::<u64>(), 0..4).prop_map(Value::Uint64Array),
            prop::collection::vec(text(), 0..4).prop_map(Value::StringArray),
        ];
        leaf.prop_recursive(depth, 24, 4, |inner| {
            prop_oneof![
                list(inner.clone()).prop_map(Value::NvList),
                prop::collection::vec(list(inner), 0..3).prop_map(Value::NvListArray),
            ]
        })
    }

    /// A list of pairs whose values `values` makes.
    fn list(values: impl Strategy<Value = Value>) -> impl Strategy<Value = NvList> {
        prop::collection::vec(("[a-z_]{0,9}", values), 0..5).prop_map(|pairs| {
            pairs
                .into_iter()
                .fold(NvList::new(), |list, (name, value)| list.with(&name, value))
        })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-ZFS-1. Technique: property, a round trip over
        /// every type. Oracle: the reader is the writer's inverse.
        #[test]
        fn every_list_packed_is_read_back_as_it_was(list in list(value(3))) {
            let bytes = list.encoded();
            assert_eq!(bytes.as_ref().map(|bytes| read(bytes)), Ok(Ok(list)));
        }

        /// Verifies: REQ-ZFS-1. Technique: property, arbitrary bytes.
        /// Oracle: the reader answers and never panics.
        #[test]
        fn any_bytes_are_read_or_refused(bytes in prop::collection::vec(any::<u8>(), 0..256)) {
            let read = read(&bytes);
            if let Ok(list) = read {
                let again = list.encoded().unwrap_or_default();
                assert_eq!(&bytes[..again.len()], again.as_slice());
                assert!(bytes[again.len()..].iter().all(|byte| *byte == 0));
            }
        }
    }
}
