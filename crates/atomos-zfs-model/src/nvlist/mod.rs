// SPDX-License-Identifier: Apache-2.0

//! Follows `zfs`: `include/sys/nvpair.h`, `include/libnvpair.h`; read and
//! written anew, no line translated: the list held in Rust.
//!
//! A name-value list, ZFS's one structured value (`nvlist_t` of
//! `<libnvpair.h>`, OpenZFS 2.4.5): what libzfs is given -- a pool's vdev
//! tree, the properties of a creation, the arguments of a command -- and
//! what it answers -- a pool's configuration and the stats in it, a record
//! of its history, an event.
//!
//! The list is held in Rust, as [`NvList`], and crosses into the library
//! only in its packed form, the XDR encoding `nvlist_pack(3)` writes and
//! `nvlist_unpack(3)` reads with `NV_ENCODE_XDR`: [`read`] decodes it and
//! [`NvList::encoded`] writes it, byte for byte as libnvpair does, so that
//! the binding's `unsafe` makes two calls for a list, one each way, and
//! never walks a C structure pair by pair. The reader is the boundary of
//! the library's answers and is held to any input (its fuzz target
//! `read_nvlist`).

mod xdr;

pub use xdr::{DEEPEST, Malformed, Unencodable, read};

/// A name-value list: its pairs, in the order they were added, and whether
/// a name is held once (`NV_UNIQUE_NAME`, as `fnvlist_alloc` makes every
/// list libzfs builds).
#[derive(Debug, Clone, PartialEq)]
pub struct NvList {
    /// The pairs, in their order.
    pairs: Vec<(String, Value)>,
    /// The list's persistent flags, `nvl_nvflag`: `NV_UNIQUE_NAME` (1),
    /// `NV_UNIQUE_NAME_TYPE` (2), or neither.
    flags: u32,
}

/// `NV_UNIQUE_NAME`, `<sys/nvpair.h>`: a name is held once.
pub const UNIQUE_NAME: u32 = 0x1;

/// `NV_UNIQUE_NAME_TYPE`, `<sys/nvpair.h>`: a name is held once per type.
pub const UNIQUE_NAME_TYPE: u32 = 0x2;

impl Default for NvList {
    fn default() -> Self {
        Self::new()
    }
}

impl NvList {
    /// An empty list whose names are each held once, as
    /// `fnvlist_alloc()` (`<libnvpair.h>`) makes one.
    #[must_use]
    pub fn new() -> Self {
        Self {
            pairs: Vec::new(),
            flags: UNIQUE_NAME,
        }
    }

    /// An empty list of the persistent flags `flags`, as a packed list
    /// says them.
    #[must_use]
    pub(crate) fn with_flags(flags: u32) -> Self {
        Self {
            pairs: Vec::new(),
            flags,
        }
    }

    /// The list's persistent flags, `nvl_nvflag`.
    #[must_use]
    pub fn flags(&self) -> u32 {
        self.flags
    }

    /// The list with `value` added under `name`: in a list whose names are
    /// held once, in place of a pair of that name, as `nvlist_add_*`
    /// replaces it (`<libnvpair.h>`); in one whose names are held once per
    /// type, in place of a pair of that name and type.
    #[must_use]
    pub fn with(mut self, name: &str, value: Value) -> Self {
        self.add(name, value);
        self
    }

    /// `value` added under `name`, as [`NvList::with`] adds it.
    pub fn add(&mut self, name: &str, value: Value) {
        if self.flags & UNIQUE_NAME != 0 {
            self.pairs.retain(|(held, _)| held != name);
        } else if self.flags & UNIQUE_NAME_TYPE != 0 {
            let kind = value.kind();
            self.pairs
                .retain(|(held, other)| held != name || other.kind() != kind);
        }
        self.pairs.push((name.to_owned(), value));
    }

    /// The pairs, in their order.
    #[must_use]
    pub fn pairs(&self) -> &[(String, Value)] {
        &self.pairs
    }

    /// Whether the list holds no pair.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pairs.is_empty()
    }

    /// The first value of the name `name`, as `nvlist_lookup_*` finds it.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Value> {
        self.pairs
            .iter()
            .find(|(held, _)| held == name)
            .map(|(_, value)| value)
    }

    /// The `uint64` of the name `name`, as `nvlist_lookup_uint64` reads it.
    #[must_use]
    pub fn uint64(&self, name: &str) -> Option<u64> {
        match self.get(name) {
            Some(Value::Uint64(value)) => Some(*value),
            _ => None,
        }
    }

    /// The string of the name `name`, as `nvlist_lookup_string` reads it.
    #[must_use]
    pub fn string(&self, name: &str) -> Option<&str> {
        match self.get(name) {
            Some(Value::String(value)) => Some(value),
            _ => None,
        }
    }

    /// The list of the name `name`, as `nvlist_lookup_nvlist` reads it.
    #[must_use]
    pub fn nvlist(&self, name: &str) -> Option<&NvList> {
        match self.get(name) {
            Some(Value::NvList(value)) => Some(value),
            _ => None,
        }
    }

    /// The lists of the name `name`, as `nvlist_lookup_nvlist_array` reads
    /// them.
    #[must_use]
    pub fn nvlists(&self, name: &str) -> Option<&[NvList]> {
        match self.get(name) {
            Some(Value::NvListArray(value)) => Some(value),
            _ => None,
        }
    }

    /// The `uint64` array of the name `name`, as
    /// `nvlist_lookup_uint64_array` reads it.
    #[must_use]
    pub fn uint64s(&self, name: &str) -> Option<&[u64]> {
        match self.get(name) {
            Some(Value::Uint64Array(value)) => Some(value),
            _ => None,
        }
    }

    /// Whether the list holds the flag `name`, a pair of type `boolean`
    /// (`nvlist_lookup_boolean`), which has no value.
    #[must_use]
    pub fn flag(&self, name: &str) -> bool {
        matches!(self.get(name), Some(Value::Boolean))
    }
}

/// A pair's value, one variant for each `data_type_t` of `<sys/nvpair.h>`
/// a packed list can hold -- all of them, `DATA_TYPE_UNKNOWN` and
/// `DATA_TYPE_DONTCARE` being no value's.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// `DATA_TYPE_BOOLEAN`: a flag, present or not, with no value.
    Boolean,
    /// `DATA_TYPE_BOOLEAN_VALUE`.
    BooleanValue(bool),
    /// `DATA_TYPE_BYTE`.
    Byte(u8),
    /// `DATA_TYPE_INT8`.
    Int8(i8),
    /// `DATA_TYPE_UINT8`.
    Uint8(u8),
    /// `DATA_TYPE_INT16`.
    Int16(i16),
    /// `DATA_TYPE_UINT16`.
    Uint16(u16),
    /// `DATA_TYPE_INT32`.
    Int32(i32),
    /// `DATA_TYPE_UINT32`.
    Uint32(u32),
    /// `DATA_TYPE_INT64`.
    Int64(i64),
    /// `DATA_TYPE_UINT64`.
    Uint64(u64),
    /// `DATA_TYPE_HRTIME`: nanoseconds.
    Hrtime(i64),
    /// `DATA_TYPE_DOUBLE`.
    Double(f64),
    /// `DATA_TYPE_STRING`: no NUL inside it.
    String(String),
    /// `DATA_TYPE_BOOLEAN_ARRAY`.
    BooleanArray(Vec<bool>),
    /// `DATA_TYPE_BYTE_ARRAY`.
    ByteArray(Vec<u8>),
    /// `DATA_TYPE_INT8_ARRAY`.
    Int8Array(Vec<i8>),
    /// `DATA_TYPE_UINT8_ARRAY`.
    Uint8Array(Vec<u8>),
    /// `DATA_TYPE_INT16_ARRAY`.
    Int16Array(Vec<i16>),
    /// `DATA_TYPE_UINT16_ARRAY`.
    Uint16Array(Vec<u16>),
    /// `DATA_TYPE_INT32_ARRAY`.
    Int32Array(Vec<i32>),
    /// `DATA_TYPE_UINT32_ARRAY`.
    Uint32Array(Vec<u32>),
    /// `DATA_TYPE_INT64_ARRAY`.
    Int64Array(Vec<i64>),
    /// `DATA_TYPE_UINT64_ARRAY`.
    Uint64Array(Vec<u64>),
    /// `DATA_TYPE_STRING_ARRAY`: no NUL inside any.
    StringArray(Vec<String>),
    /// `DATA_TYPE_NVLIST`.
    NvList(NvList),
    /// `DATA_TYPE_NVLIST_ARRAY`.
    NvListArray(Vec<NvList>),
}

/// The type of a value, as `data_type_t` numbers it (`<sys/nvpair.h>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// `DATA_TYPE_BOOLEAN`, 1.
    Boolean,
    /// `DATA_TYPE_BYTE`, 2.
    Byte,
    /// `DATA_TYPE_INT16`, 3.
    Int16,
    /// `DATA_TYPE_UINT16`, 4.
    Uint16,
    /// `DATA_TYPE_INT32`, 5.
    Int32,
    /// `DATA_TYPE_UINT32`, 6.
    Uint32,
    /// `DATA_TYPE_INT64`, 7.
    Int64,
    /// `DATA_TYPE_UINT64`, 8.
    Uint64,
    /// `DATA_TYPE_STRING`, 9.
    String,
    /// `DATA_TYPE_BYTE_ARRAY`, 10.
    ByteArray,
    /// `DATA_TYPE_INT16_ARRAY`, 11.
    Int16Array,
    /// `DATA_TYPE_UINT16_ARRAY`, 12.
    Uint16Array,
    /// `DATA_TYPE_INT32_ARRAY`, 13.
    Int32Array,
    /// `DATA_TYPE_UINT32_ARRAY`, 14.
    Uint32Array,
    /// `DATA_TYPE_INT64_ARRAY`, 15.
    Int64Array,
    /// `DATA_TYPE_UINT64_ARRAY`, 16.
    Uint64Array,
    /// `DATA_TYPE_STRING_ARRAY`, 17.
    StringArray,
    /// `DATA_TYPE_HRTIME`, 18.
    Hrtime,
    /// `DATA_TYPE_NVLIST`, 19.
    NvList,
    /// `DATA_TYPE_NVLIST_ARRAY`, 20.
    NvListArray,
    /// `DATA_TYPE_BOOLEAN_VALUE`, 21.
    BooleanValue,
    /// `DATA_TYPE_INT8`, 22.
    Int8,
    /// `DATA_TYPE_UINT8`, 23.
    Uint8,
    /// `DATA_TYPE_BOOLEAN_ARRAY`, 24.
    BooleanArray,
    /// `DATA_TYPE_INT8_ARRAY`, 25.
    Int8Array,
    /// `DATA_TYPE_UINT8_ARRAY`, 26.
    Uint8Array,
    /// `DATA_TYPE_DOUBLE`, 27.
    Double,
}

impl Kind {
    /// Every kind, in the order of their numbers.
    pub const ALL: [Self; 27] = [
        Self::Boolean,
        Self::Byte,
        Self::Int16,
        Self::Uint16,
        Self::Int32,
        Self::Uint32,
        Self::Int64,
        Self::Uint64,
        Self::String,
        Self::ByteArray,
        Self::Int16Array,
        Self::Uint16Array,
        Self::Int32Array,
        Self::Uint32Array,
        Self::Int64Array,
        Self::Uint64Array,
        Self::StringArray,
        Self::Hrtime,
        Self::NvList,
        Self::NvListArray,
        Self::BooleanValue,
        Self::Int8,
        Self::Uint8,
        Self::BooleanArray,
        Self::Int8Array,
        Self::Uint8Array,
        Self::Double,
    ];

    /// Its number, `data_type_t`'s.
    #[must_use]
    pub fn number(self) -> i32 {
        match self {
            Self::Boolean => 1,
            Self::Byte => 2,
            Self::Int16 => 3,
            Self::Uint16 => 4,
            Self::Int32 => 5,
            Self::Uint32 => 6,
            Self::Int64 => 7,
            Self::Uint64 => 8,
            Self::String => 9,
            Self::ByteArray => 10,
            Self::Int16Array => 11,
            Self::Uint16Array => 12,
            Self::Int32Array => 13,
            Self::Uint32Array => 14,
            Self::Int64Array => 15,
            Self::Uint64Array => 16,
            Self::StringArray => 17,
            Self::Hrtime => 18,
            Self::NvList => 19,
            Self::NvListArray => 20,
            Self::BooleanValue => 21,
            Self::Int8 => 22,
            Self::Uint8 => 23,
            Self::BooleanArray => 24,
            Self::Int8Array => 25,
            Self::Uint8Array => 26,
            Self::Double => 27,
        }
    }

    /// The kind numbered `number`, if any is.
    #[must_use]
    pub fn of(number: i32) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.number() == number)
    }
}

impl Value {
    /// Its type.
    #[must_use]
    pub fn kind(&self) -> Kind {
        match self {
            Self::Boolean => Kind::Boolean,
            Self::BooleanValue(_) => Kind::BooleanValue,
            Self::Byte(_) => Kind::Byte,
            Self::Int8(_) => Kind::Int8,
            Self::Uint8(_) => Kind::Uint8,
            Self::Int16(_) => Kind::Int16,
            Self::Uint16(_) => Kind::Uint16,
            Self::Int32(_) => Kind::Int32,
            Self::Uint32(_) => Kind::Uint32,
            Self::Int64(_) => Kind::Int64,
            Self::Uint64(_) => Kind::Uint64,
            Self::Hrtime(_) => Kind::Hrtime,
            Self::Double(_) => Kind::Double,
            Self::String(_) => Kind::String,
            Self::BooleanArray(_) => Kind::BooleanArray,
            Self::ByteArray(_) => Kind::ByteArray,
            Self::Int8Array(_) => Kind::Int8Array,
            Self::Uint8Array(_) => Kind::Uint8Array,
            Self::Int16Array(_) => Kind::Int16Array,
            Self::Uint16Array(_) => Kind::Uint16Array,
            Self::Int32Array(_) => Kind::Int32Array,
            Self::Uint32Array(_) => Kind::Uint32Array,
            Self::Int64Array(_) => Kind::Int64Array,
            Self::Uint64Array(_) => Kind::Uint64Array,
            Self::StringArray(_) => Kind::StringArray,
            Self::NvList(_) => Kind::NvList,
            Self::NvListArray(_) => Kind::NvListArray,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Kind, NvList, UNIQUE_NAME, UNIQUE_NAME_TYPE, Value};

    /// Verifies: REQ-ZFS-1. Technique: equivalence partitioning of the
    /// three uniqueness flags. Oracle: specification (`nvlist_add_*` in
    /// `<libnvpair.h>`).
    #[test]
    fn a_name_added_again_replaces_its_pair_as_the_list_s_flags_say() {
        let unique = NvList::new()
            .with("a", Value::Uint64(1))
            .with("b", Value::Uint64(2))
            .with("a", Value::String("x".to_owned()));
        assert_eq!(unique.flags(), UNIQUE_NAME);
        assert_eq!(
            unique.pairs(),
            &[
                ("b".to_owned(), Value::Uint64(2)),
                ("a".to_owned(), Value::String("x".to_owned()))
            ]
        );
        let per_type = NvList::with_flags(UNIQUE_NAME_TYPE)
            .with("a", Value::Uint64(1))
            .with("a", Value::String("x".to_owned()))
            .with("a", Value::Uint64(3));
        assert_eq!(
            per_type.pairs(),
            &[
                ("a".to_owned(), Value::String("x".to_owned())),
                ("a".to_owned(), Value::Uint64(3))
            ]
        );
        let any = NvList::with_flags(0)
            .with("a", Value::Uint64(1))
            .with("a", Value::Uint64(1));
        assert_eq!(any.pairs().len(), 2);
        assert!(NvList::default().is_empty());
    }

    /// Verifies: REQ-ZFS-1. Technique: equivalence partitioning of each
    /// lookup by the value's type. Oracle: specification
    /// (`nvlist_lookup_*`).
    #[test]
    fn a_lookup_answers_only_the_type_it_asks_for() {
        let inner = NvList::new().with("x", Value::Boolean);
        let list = NvList::new()
            .with("number", Value::Uint64(7))
            .with("text", Value::String("t".to_owned()))
            .with("list", Value::NvList(inner.clone()))
            .with("lists", Value::NvListArray(vec![inner.clone()]))
            .with("numbers", Value::Uint64Array(vec![1, 2]))
            .with("flag", Value::Boolean);
        assert_eq!(list.uint64("number"), Some(7));
        assert_eq!(list.uint64("text"), None);
        assert_eq!(list.string("text"), Some("t"));
        assert_eq!(list.string("number"), None);
        assert_eq!(list.nvlist("list"), Some(&inner));
        assert_eq!(list.nvlist("lists"), None);
        assert_eq!(list.nvlists("lists"), Some(&[inner][..]));
        assert_eq!(list.nvlists("list"), None);
        assert_eq!(list.uint64s("numbers"), Some(&[1, 2][..]));
        assert_eq!(list.uint64s("number"), None);
        assert!(list.flag("flag"));
        assert!(!list.flag("number"));
        assert_eq!(list.get("none"), None);
    }

    /// Verifies: REQ-ZFS-1. Technique: exhaustive over `data_type_t`.
    /// Oracle: specification (`<sys/nvpair.h>`, OpenZFS 2.4.5: the
    /// numbers 1 to 27, in its order).
    #[test]
    fn every_kind_has_its_number_and_is_found_by_it() {
        for (index, kind) in Kind::ALL.into_iter().enumerate() {
            let number = i32::try_from(index).map_or(0, |index| index + 1);
            assert_eq!(kind.number(), number, "{kind:?}");
            assert_eq!(Kind::of(number), Some(kind));
        }
        assert_eq!(Kind::of(0), None);
        assert_eq!(Kind::of(-1), None);
        assert_eq!(Kind::of(28), None);
    }

    /// Verifies: REQ-ZFS-1. Technique: exhaustive over the values' types.
    /// Oracle: specification.
    #[test]
    fn every_value_says_its_kind() {
        let values = [
            (Value::Boolean, Kind::Boolean),
            (Value::BooleanValue(true), Kind::BooleanValue),
            (Value::Byte(1), Kind::Byte),
            (Value::Int8(-1), Kind::Int8),
            (Value::Uint8(1), Kind::Uint8),
            (Value::Int16(-1), Kind::Int16),
            (Value::Uint16(1), Kind::Uint16),
            (Value::Int32(-1), Kind::Int32),
            (Value::Uint32(1), Kind::Uint32),
            (Value::Int64(-1), Kind::Int64),
            (Value::Uint64(1), Kind::Uint64),
            (Value::Hrtime(1), Kind::Hrtime),
            (Value::Double(0.5), Kind::Double),
            (Value::String(String::new()), Kind::String),
            (Value::BooleanArray(vec![]), Kind::BooleanArray),
            (Value::ByteArray(vec![]), Kind::ByteArray),
            (Value::Int8Array(vec![]), Kind::Int8Array),
            (Value::Uint8Array(vec![]), Kind::Uint8Array),
            (Value::Int16Array(vec![]), Kind::Int16Array),
            (Value::Uint16Array(vec![]), Kind::Uint16Array),
            (Value::Int32Array(vec![]), Kind::Int32Array),
            (Value::Uint32Array(vec![]), Kind::Uint32Array),
            (Value::Int64Array(vec![]), Kind::Int64Array),
            (Value::Uint64Array(vec![]), Kind::Uint64Array),
            (Value::StringArray(vec![]), Kind::StringArray),
            (Value::NvList(NvList::new()), Kind::NvList),
            (Value::NvListArray(vec![]), Kind::NvListArray),
        ];
        assert_eq!(values.len(), Kind::ALL.len());
        for (value, kind) in values {
            assert_eq!(value.kind(), kind);
        }
    }
}
