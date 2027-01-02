// SPDX-License-Identifier: GPL-3.0-or-later

//! The files the Clocks keep a person's state in, under
//! `$XDG_STATE_HOME/atomos-clocks/` (decision 0138), the XDG Base Directory
//! specification's place for "data that should persist between restarts":
//! state, not settings -- it changes while the clocks run, and a person
//! never sets it.
//!
//! Each file is one CBOR data item (RFC 8949) in the deterministic form of
//! its section 4.2.1, written and read by `atomos-cbor`, the one encoding
//! of an app's own small files (decision 0322): Clocks keeps its
//! stopwatches in [`STOPWATCHES`], an array of records
//! ([`stopwatches`]); the alarm service its alarms and timers in
//! [`ALARMS`], a map of the two lists ([`alarms`]). A record is a map of
//! its keys, each a text, to its values: a text, an integer, or an array of
//! integers -- the model's own ([`atomos_clocks_model::record`]); its keys
//! come back in the order of their texts, and the model reads a record by
//! its keys alone. The form is open to keys added later: a key the reader
//! does not know, in a record or in the map of [`ALARMS`], is passed over,
//! not refused -- a later service's inputs of an alarm (its anchor, whether
//! it was set on a clock known to be set) ride in the alarm's record as
//! keys of their own. A file is replaced whole and durable once written,
//! readable by the person alone (mode 0o600,
//! `atomos_syscall_process::replacement::replace`).
//!
//! A file is untrusted input (rules R18.2): it is read under one bound,
//! [`ADMISSION`] -- its size, its depth, no tag, no float, the
//! deterministic form required --, and one outside it, or not of its
//! file's shape, is refused whole ([`Refused`]). A value of a type the
//! records never hold is handed on by the name of its kind, for the
//! model's reader to refuse the record (see [`record_of`]).
//!
//! The time since boot a record keeps counts in one boot: its identity is
//! the kernel's, at [`BOOT_ID`] ([`boot`]).

use std::path::{Path, PathBuf};

use atomos_cbor::{Admission, Form, Integer, Map, Value as Cbor};
use atomos_clocks_model::moment;
use atomos_clocks_model::record::{Record, Value};

/// The directory under the person's state directory the Clocks keep their
/// files in.
pub const DIRECTORY: &str = "atomos-clocks";

/// Clocks' file of stopwatches.
pub const STOPWATCHES: &str = "stopwatches";

/// The alarm service's file of alarms and timers.
pub const ALARMS: &str = "alarms";

/// The key of [`ALARMS`]' list of alarms.
pub const ALARMS_KEY: &str = "alarms";

/// The key of [`ALARMS`]' list of timers.
pub const TIMERS_KEY: &str = "timers";

/// Where the kernel gives the identity of the boot.
pub const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";

/// The most bytes a file takes: the longest a file of the records' own
/// bounds can be, and some again. The largest is a file of stopwatches --
/// 100 of them ([`atomos_clocks_model::stopwatch::LIMIT`]), each with
/// 10,000 laps of nine bytes at most and a name of 1,000 characters of
/// four bytes, under 95 KB each, 9.5 MB all; the service's 256 alarms and
/// 256 timers take under 2.5 MB.
pub const LONGEST: usize = 16 << 20;

/// What a file of the Clocks' admits, stated once for every file: a
/// record's array of integers is the deepest item -- within a record,
/// within a list, within the file's map --, four levels; no tag and no
/// float, which no record holds; and the deterministic form required, so
/// that a file reads only as it was written.
pub const ADMISSION: Admission<'static> = Admission {
    depth: 4,
    length: LONGEST,
    tags: &[],
    floats: false,
    form: Some(Form::Deterministic),
};

/// Why a file is refused whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    /// Its bytes are no CBOR item within [`ADMISSION`].
    #[error("the file is no CBOR item of the Clocks' admission")]
    Unread(#[from] atomos_cbor::Error),
    /// Its item is not of its file's shape: an array of records, or a map
    /// of the alarms' and the timers' lists; or a record is no map of
    /// texts.
    #[error("the file is not of its shape")]
    Shape,
}

/// The path of the file `name` under `state`, the person's state directory
/// (`atomos_directories::Directories::base` of `Base::State`).
#[must_use]
pub fn path(state: &Path, name: &str) -> PathBuf {
    state.join(DIRECTORY).join(name)
}

/// The records of a file of [`STOPWATCHES`], in its order.
///
/// # Errors
///
/// [`Refused`] where `bytes` are no item within [`ADMISSION`], or no array
/// of records.
pub fn stopwatches(bytes: &[u8]) -> Result<Vec<Record>, Refused> {
    list(&atomos_cbor::read(bytes, &ADMISSION)?.value)
}

/// The bytes of a file of [`STOPWATCHES`] of `records`.
#[must_use]
pub fn stopwatches_written(records: &[Record]) -> Vec<u8> {
    written(&listed(records))
}

/// The alarms' and the timers' records of a file of [`ALARMS`], each list
/// in its order. The map's other keys are passed over, as a record's are:
/// the form is open to what a later service keeps beside the two lists.
///
/// # Errors
///
/// [`Refused`] where `bytes` are no item within [`ADMISSION`], or no map of
/// [`ALARMS_KEY`] and [`TIMERS_KEY`], each an array of records.
pub fn alarms(bytes: &[u8]) -> Result<(Vec<Record>, Vec<Record>), Refused> {
    let Cbor::Map(map) = atomos_cbor::read(bytes, &ADMISSION)?.value else {
        return Err(Refused::Shape);
    };
    let lists = |key: &str| {
        map.get(&Cbor::Text(key.to_owned()))
            .ok_or(Refused::Shape)
            .and_then(list)
    };
    Ok((lists(ALARMS_KEY)?, lists(TIMERS_KEY)?))
}

/// The bytes of a file of [`ALARMS`] of `alarms` and `timers`.
#[must_use]
pub fn alarms_written(alarms: &[Record], timers: &[Record]) -> Vec<u8> {
    let mut map = Map::new();
    map.insert(Cbor::Text(ALARMS_KEY.to_owned()), listed(alarms));
    map.insert(Cbor::Text(TIMERS_KEY.to_owned()), listed(timers));
    written(&Cbor::Map(map))
}

/// `value` written in the deterministic form, which every value has
/// (`atomos_cbor::write`): the empty default is never taken.
fn written(value: &Cbor) -> Vec<u8> {
    atomos_cbor::write(value, Form::Deterministic).unwrap_or_default()
}

/// The records of an array of them.
fn list(value: &Cbor) -> Result<Vec<Record>, Refused> {
    value
        .as_array()
        .ok_or(Refused::Shape)?
        .iter()
        .map(|record| record_of(record).ok_or(Refused::Shape))
        .collect()
}

/// The array of `records`.
fn listed(records: &[Record]) -> Cbor {
    Cbor::Array(records.iter().map(recorded).collect())
}

/// The record of a map of texts, its entries in the map's order; none
/// where the value is no map, or a key no text. A value is the model's
/// where it is a text, an integer of 64 bits or an array of them, and
/// otherwise handed on by the name of its kind, which the model's reader
/// refuses (`record::Error::WrongType`).
#[must_use]
pub fn record_of(value: &Cbor) -> Option<Record> {
    let Cbor::Map(map) = value else {
        return None;
    };
    map.iter()
        .map(|(key, value)| Some((key.as_text()?.to_owned(), of_value(value))))
        .collect()
}

/// The model's value of a CBOR value: a text, an integer of 64 bits, or an
/// array of them; any other handed on by the name of its kind.
fn of_value(value: &Cbor) -> Value {
    let other = |kind: &str| Value::Other(kind.to_owned());
    match value {
        Cbor::Text(text) => Value::Text(text.clone()),
        Cbor::Integer(_) => {
            integer(value).map_or_else(|| other("an integer beyond 64 bits"), Value::Integer)
        }
        Cbor::Array(items) => items
            .iter()
            .map(integer)
            .collect::<Option<Vec<i64>>>()
            .map_or_else(|| other("an array of more than integers"), Value::Integers),
        Cbor::Bytes(_) => other("a byte string"),
        Cbor::Map(_) => other("a map"),
        Cbor::Tag(..) => other("a tag"),
        Cbor::Bool(_) => other("a truth"),
        Cbor::Null | Cbor::Undefined | Cbor::Simple(_) => other("a simple value"),
        Cbor::Float(_) => other("a floating-point value"),
    }
}

/// The integer of 64 bits a value is, where it is one.
fn integer(value: &Cbor) -> Option<i64> {
    i64::try_from(value.as_integer()?).ok()
}

/// The map of a record: each entry of a type the model writes, under its
/// key.
fn recorded(record: &Record) -> Cbor {
    let mut map = Map::new();
    for (key, value) in record {
        let value = match value {
            Value::Text(text) => Cbor::Text(text.clone()),
            Value::Integer(integer) => Cbor::Integer(Integer::from(*integer)),
            Value::Integers(integers) => Cbor::Array(
                integers
                    .iter()
                    .map(|integer| Cbor::Integer(Integer::from(*integer)))
                    .collect(),
            ),
            Value::Other(_) => continue,
        };
        map.insert(Cbor::Text(key.clone()), value);
    }
    Cbor::Map(map)
}

/// The identity of the boot, as the kernel writes it -- its UUID and a line
/// break -- or none where `text` is not one.
#[must_use]
pub fn boot(text: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(text).ok()?;
    let identity = text.strip_suffix('\n').unwrap_or(text);
    moment::is_boot(identity).then(|| identity.to_owned())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;

    use atomos_cbor::{Fault, Form, Integer, Map, Value as Cbor};
    use atomos_clocks_model::alarm::Alarm;
    use atomos_clocks_model::record::{self, Record, Value};

    use super::{
        ADMISSION, ALARMS, ALARMS_KEY, LONGEST, Refused, alarms, alarms_written, boot, path,
        record_of, stopwatches, stopwatches_written,
    };

    /// A boot's identity.
    const BOOT: &str = "0d7f3c6e-55aa-4f0e-9b1c-2a3b4c5d6e7f";

    /// `record`'s entries in the order a file gives them back: a map's,
    /// of its keys as texts (`atomos_cbor::Map`).
    fn in_file_order(mut record: Record) -> Record {
        record.sort_by(|one, other| one.0.cmp(&other.0));
        record
    }

    /// A record of each value the model writes.
    fn every_kind() -> Record {
        vec![
            ("name".to_owned(), Value::Text("Wake".to_owned())),
            ("hour".to_owned(), Value::Integer(7)),
            ("ends".to_owned(), Value::Integer(i64::MIN)),
            ("days".to_owned(), Value::Integers(vec![1, 5])),
            ("laps".to_owned(), Value::Integers(Vec::new())),
        ]
    }

    /// The bytes of `value` in the deterministic form.
    fn bytes(value: &Cbor) -> Vec<u8> {
        atomos_cbor::write(value, Form::Deterministic).unwrap_or_default()
    }

    /// The map of `entries`, each key a text.
    fn map(entries: Vec<(&str, Cbor)>) -> Cbor {
        let mut map = Map::new();
        for (key, value) in entries {
            map.insert(Cbor::Text(key.to_owned()), value);
        }
        Cbor::Map(map)
    }

    #[test]
    fn the_kernel_s_boot_identity_is_read_without_its_line_break() {
        assert_eq!(boot(format!("{BOOT}\n").as_bytes()).as_deref(), Some(BOOT));
        assert_eq!(boot(BOOT.as_bytes()).as_deref(), Some(BOOT));
        assert_eq!(boot(b"not a boot\n"), None);
        assert_eq!(boot(&[0xff; 37]), None);
        assert_eq!(
            path(Path::new("/state"), ALARMS),
            Path::new("/state/atomos-clocks/alarms")
        );
    }

    /// Verifies: R18.2. Technique: partition (each file, each value the
    /// model writes, an empty list). Oracle: relation (what is written
    /// reads back, its keys in the form's order) and specification (RFC
    /// 8949 section 4.2.1: the bytes are those of the deterministic form).
    #[test]
    fn each_file_reads_back_as_written_in_the_deterministic_form() {
        let records = vec![every_kind(), Vec::new()];
        let written = stopwatches_written(&records);
        let read = stopwatches(&written)
            .unwrap_or_else(|refused| panic!("{}", atomos_error::said(&refused)));
        assert_eq!(
            read,
            records.into_iter().map(in_file_order).collect::<Vec<_>>()
        );
        assert_eq!(stopwatches_written(&read), written);
        let written = alarms_written(&[every_kind()], &[]);
        assert_eq!(
            alarms(&written),
            Ok((vec![in_file_order(every_kind())], Vec::new()))
        );
        let decoded = atomos_cbor::read(&written, &ADMISSION)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(decoded.forms.departure(Form::Deterministic), None);
        assert_eq!(bytes(&decoded.value), written);
    }

    /// Verifies: R18.2. Technique: partition (a key more in the file's
    /// map, keys more in an alarm's record: an integer, a truth).
    /// Oracle: specification (the module: the form is open to keys added
    /// later; the model reads a record by the keys it knows).
    #[test]
    fn a_later_service_s_keys_are_passed_over_in_the_file_and_the_record() {
        let alarm = Alarm::new("0123456789abcdef0123456789abcdef".to_owned(), 7, 30);
        let Cbor::Map(mut later) = record_of_alarm(&alarm) else {
            panic!("an alarm's record is no map");
        };
        later.insert(
            Cbor::Text("anchor".to_owned()),
            Cbor::Integer(Integer::from(1_798_850_000_i64)),
        );
        later.insert(
            Cbor::Text("set-on-a-known-clock".to_owned()),
            Cbor::Bool(true),
        );
        let file = map(vec![
            ("alarms", Cbor::Array(vec![Cbor::Map(later)])),
            ("timers", Cbor::Array(Vec::new())),
            ("kept-since", Cbor::Integer(Integer::from(1_i64))),
        ]);
        let (read, timers) = alarms(&bytes(&file))
            .unwrap_or_else(|refused| panic!("{}", atomos_error::said(&refused)));
        assert_eq!(timers, Vec::<Record>::new());
        let [record] = &read[..] else {
            panic!("not one alarm: {read:?}");
        };
        assert_eq!(
            record::alarm(record).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            alarm
        );
    }

    /// The CBOR map of `alarm`'s record, as a file keeps it.
    fn record_of_alarm(alarm: &Alarm) -> Cbor {
        let written = alarms_written(&[record::alarm_record(alarm)], &[]);
        let Cbor::Map(file) = atomos_cbor::read(&written, &ADMISSION)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .value
        else {
            panic!("a file of alarms is no map");
        };
        file.get(&Cbor::Text(ALARMS_KEY.to_owned()))
            .and_then(Cbor::as_array)
            .and_then(|records| records.first())
            .cloned()
            .unwrap_or_else(|| panic!("the alarm is not in its file"))
    }

    /// Verifies: R18.2. Technique: partition (a value the model never
    /// writes). Oracle: specification (the module: left out).
    #[test]
    fn a_value_the_model_never_writes_is_left_out() {
        let record = vec![
            ("hour".to_owned(), Value::Integer(7)),
            ("active".to_owned(), Value::Other("b".to_owned())),
        ];
        assert_eq!(
            stopwatches(&stopwatches_written(&[record])),
            Ok(vec![vec![("hour".to_owned(), Value::Integer(7))]])
        );
    }

    /// Verifies: R18.2. Technique: partition (every kind of CBOR value the
    /// records do not hold). Oracle: specification (the module: handed on
    /// by the name of its kind, for the model to refuse).
    #[test]
    fn a_value_of_another_kind_is_handed_on_by_its_kind_s_name() {
        let beyond =
            Integer::new(i128::from(i64::MAX) + 1).unwrap_or_else(|| panic!("an integer of CBOR"));
        let cases = [
            (Cbor::Integer(beyond), "an integer beyond 64 bits"),
            (
                Cbor::Array(vec![Cbor::Text("a".to_owned())]),
                "an array of more than integers",
            ),
            (Cbor::Bytes(vec![1]), "a byte string"),
            (Cbor::Map(Map::new()), "a map"),
            (Cbor::Tag(1, Box::new(Cbor::Null)), "a tag"),
            (Cbor::Bool(true), "a truth"),
            (Cbor::Null, "a simple value"),
            (Cbor::Undefined, "a simple value"),
            (
                Cbor::Simple(
                    atomos_cbor::Simple::new(16).unwrap_or_else(|| panic!("a simple value")),
                ),
                "a simple value",
            ),
            (
                Cbor::Float(atomos_cbor::Float::from(0.5)),
                "a floating-point value",
            ),
        ];
        for (value, kind) in cases {
            assert_eq!(
                record_of(&map(vec![("key", value)])),
                Some(vec![("key".to_owned(), Value::Other(kind.to_owned()))]),
                "{kind}"
            );
        }
        let mut numbered = Map::new();
        numbered.insert(Cbor::Integer(Integer::from(1_i64)), Cbor::Null);
        assert_eq!(record_of(&Cbor::Map(numbered)), None, "a key no text");
        assert_eq!(record_of(&Cbor::Null), None, "no map");
    }

    /// Verifies: R18.2. Technique: partition (each way a file breaks the
    /// admission or its shape). Oracle: specification (the module:
    /// refused whole).
    #[test]
    fn a_file_outside_the_admission_or_its_shape_is_refused_whole() {
        let fault = |bytes: &[u8]| match stopwatches(bytes) {
            Err(Refused::Unread(error)) => Some(error.fault),
            _ => None,
        };
        assert!(
            matches!(fault(&[0x18, 0x01]), Some(Fault::NotInForm { .. })),
            "not deterministic"
        );
        assert_eq!(fault(&[0xc1, 0x00]), Some(Fault::TagNotAdmitted(1)));
        assert_eq!(fault(&[0xf9, 0x3c, 0x00]), Some(Fault::FloatNotAdmitted));
        assert_eq!(
            fault(&[0x81, 0x81, 0x81, 0x81, 0x81, 0x00]),
            Some(Fault::TooDeep)
        );
        assert_eq!(fault(&vec![0; LONGEST + 1]), Some(Fault::TooLong));
        assert_eq!(fault(&[0x80, 0x00]), Some(Fault::TrailingBytes));
        assert_eq!(stopwatches(&bytes(&map(Vec::new()))), Err(Refused::Shape));
        assert_eq!(
            stopwatches(&bytes(&Cbor::Array(vec![Cbor::Null]))),
            Err(Refused::Shape),
            "a record no map"
        );
        let list = || Cbor::Array(Vec::new());
        assert_eq!(
            alarms(&bytes(&Cbor::Array(Vec::new()))),
            Err(Refused::Shape)
        );
        assert_eq!(
            alarms(&bytes(&map(vec![("alarms", list())]))),
            Err(Refused::Shape),
            "no timers"
        );
        assert_eq!(
            alarms(&bytes(&map(vec![("timers", list())]))),
            Err(Refused::Shape),
            "no alarms"
        );
        assert_eq!(
            alarms(&bytes(&map(vec![
                ("alarms", list()),
                ("timers", Cbor::Null)
            ]))),
            Err(Refused::Shape),
            "a list no array"
        );
        assert_eq!(
            alarms(&bytes(&map(vec![("alarms", list()), ("timers", list())]))),
            Ok((Vec::new(), Vec::new()))
        );
        assert!(Refused::Shape.to_string().contains("shape"));
    }

    /// Any value of a record, as the model writes it.
    fn value() -> impl proptest::strategy::Strategy<Value = Value> {
        use proptest::prelude::*;
        prop_oneof![
            any::<String>().prop_map(Value::Text),
            any::<i64>().prop_map(Value::Integer),
            proptest::collection::vec(any::<i64>(), 0..9).prop_map(Value::Integers),
        ]
    }

    /// Any record the model writes: each key once.
    fn record() -> impl proptest::strategy::Strategy<Value = Record> {
        use proptest::prelude::*;
        proptest::collection::btree_map("[a-z-]{1,16}", value(), 0..12)
            .prop_map(|entries: BTreeMap<String, Value>| entries.into_iter().collect())
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: R18.2. Technique: property (any records). Oracle:
        /// relation (written, read and written again: the same records,
        /// the same bytes, in the deterministic form).
        #[test]
        fn every_file_written_reads_back_equal_in_the_deterministic_form(
            alarms_kept in proptest::collection::vec(record(), 0..6),
            timers_kept in proptest::collection::vec(record(), 0..6),
        ) {
            let sorted = |records: &[Record]| -> Vec<Record> {
                records.iter().cloned().map(in_file_order).collect()
            };
            let written = stopwatches_written(&alarms_kept);
            proptest::prop_assert_eq!(stopwatches(&written), Ok(sorted(&alarms_kept)));
            let written = alarms_written(&alarms_kept, &timers_kept);
            let read = alarms(&written);
            proptest::prop_assert_eq!(
                read.clone(),
                Ok((sorted(&alarms_kept), sorted(&timers_kept)))
            );
            let (alarms_read, timers_read) = read.unwrap_or_default();
            proptest::prop_assert_eq!(alarms_written(&alarms_read, &timers_read), written);
        }
    }
}
