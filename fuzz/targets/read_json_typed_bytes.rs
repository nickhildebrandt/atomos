// SPDX-License-Identifier: Apache-2.0

//! Any bytes as atomos-json reads them into types whose fields ask for
//! bytes -- strings read as they stand, without the check of text or of
//! control characters -- beside an integer and text: the reading of a
//! string that is not checked, which no other target reaches (roadmap
//! M3.104; archreview-r150 R150-9). The bytes go whole to the reader of a
//! slice and to the reader of a stream that hands one byte a read: the two
//! read the same value or refuse alike, never a panic, whatever line ends
//! and bytes beyond ASCII a string holds, the stream counting its columns
//! in characters (the place of a refusal the stream makes after looking at
//! the next byte is one column on from the slice's, as `tests/refusals.rs`
//! holds, so the two places are not compared here). And a value passed
//! over unread is refused as the same value read is, at the same place:
//! the bytes read as no value at all are refused where they are as a
//! value.
//!
//! Checksums: none.

use std::io::Read;

use atomos_json::Value;
use serde::Deserialize;
use serde::de::{Deserializer, IgnoredAny, SeqAccess, Visitor};

/// Bytes as a field asks for them: a string read as its bytes, or an array
/// of integers each a byte.
#[derive(Debug, PartialEq)]
struct Bytes(Vec<u8>);

impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        /// What makes [`Bytes`] of what the reader hands.
        struct Taken;

        impl<'de> Visitor<'de> for Taken {
            type Value = Bytes;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("bytes")
            }

            fn visit_bytes<E: serde::de::Error>(self, bytes: &[u8]) -> Result<Bytes, E> {
                Ok(Bytes(bytes.to_vec()))
            }

            fn visit_byte_buf<E: serde::de::Error>(self, bytes: Vec<u8>) -> Result<Bytes, E> {
                Ok(Bytes(bytes))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Bytes, A::Error> {
                let mut bytes = Vec::new();
                while let Some(byte) = sequence.next_element::<u8>()? {
                    bytes.push(byte);
                }
                Ok(Bytes(bytes))
            }
        }

        deserializer.deserialize_bytes(Taken)
    }
}

/// A record of bytes, more bytes, a name and a count, each but the first
/// where it is written.
#[derive(Debug, PartialEq, Deserialize)]
struct Record {
    /// Bytes, always written.
    data: Bytes,
    /// More bytes.
    #[serde(default)]
    more: Vec<Bytes>,
    /// Text, read checked.
    #[serde(default)]
    name: Option<String>,
    /// A count.
    #[serde(default)]
    count: Option<u64>,
}

/// A reader that hands one byte a read, as a stream of short reads does.
struct OneByte<'a>(&'a [u8]);

impl Read for OneByte<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        match (self.0.split_first(), buffer.first_mut()) {
            (Some((byte, rest)), Some(first)) => {
                *first = *byte;
                self.0 = rest;
                Ok(1)
            }
            _ => Ok(0),
        }
    }
}

/// `data` read as a `T` from the slice and from the stream: the same value,
/// or the same kind of refusal, the stream's place taken without a panic.
fn both<T>(data: &[u8])
where
    T: for<'de> Deserialize<'de> + PartialEq + std::fmt::Debug,
{
    let by_slice = atomos_json::from_slice::<T>(data);
    let by_reader = atomos_json::from_reader::<_, T>(OneByte(data));
    match (&by_slice, &by_reader) {
        (Ok(slice), Ok(reader)) => {
            assert_eq!(slice, reader, "the slice and the stream read one value")
        }
        (Err(slice), Err(reader)) => {
            assert_eq!(
                slice.fault(),
                reader.fault(),
                "the slice and the stream refuse alike: {slice} / {reader}"
            );
        }
        _ => panic!("the slice and the stream differ: {by_slice:?} / {by_reader:?}"),
    }
}

/// One run: the input read into each type by both readers, and passed over
/// as it is read as a value.
fn exercise(data: &[u8]) {
    both::<Record>(data);
    both::<Vec<Bytes>>(data);
    both::<Bytes>(data);
    let passed = atomos_json::from_slice::<IgnoredAny>(data).map_err(|error| error.to_string());
    let read = atomos_json::from_slice::<Value>(data).map_err(|error| error.to_string());
    assert_eq!(
        passed.is_ok(),
        read.is_ok(),
        "a value passed over is taken as the value read is: {passed:?} / {read:?}"
    );
    assert_eq!(
        passed.err(),
        read.err(),
        "a value passed over is refused as the value read is"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
