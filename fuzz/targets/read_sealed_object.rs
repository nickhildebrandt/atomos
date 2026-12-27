// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-CRYPTO-1, REQ-CRYPTO-2, REQ-CRYPTO-5. Technique:
//! property, state-transition. Oracle: invariant.
//! An object sealed in segments, as the object seal's opener reads it
//! (`atomos_cryptography::object`, archreview-r28 R28-10): the archive's
//! sidecar and the S3 gateway read back what an object store kept, which
//! whoever holds the store may have changed. The first byte picks the way:
//! any bytes opened as an object under a known key -- refused, or opened
//! where the layout says that length holds an object, as long as it says;
//! an object sealed, then changed by the input -- a bit flipped, cut,
//! extended, a segment dropped, swapped or repeated -- and opened: as it
//! was sealed where nothing changed, refused otherwise, and nothing handed
//! out that the object does not begin with; or a range of a sealed object,
//! opened from the bytes its span names, in the object as the input changed
//! it: the object's slice where those bytes did not change, refused
//! otherwise; and any length a `u64` counts, its layout and a span of it
//! within it. The reads come in pieces as long as the second byte says.
//!
//! Checksums: the AES-256-GCM tag of every segment under the object's own
//! key, and the AES-256-GCM-SIV seal of that key under the caller's,
//! applied by `sealed`.

use std::io::{Read, Write};

use atomos_cryptography::object::{Layout, SEALED_SEGMENT, SEGMENT, Sealer, TAG, Unwrapped};
use atomos_cryptography::seal;
use atomos_secret::Key;

/// The caller's key, and the key of every object the first way opens.
const CALLER: u8 = 0x11;
const OBJECT: u8 = 0x5a;

fn key(byte: u8) -> Key {
    Key::init_with_mut(|key| key.fill(byte))
}

/// `object` read through `opener` in pieces of `piece` bytes: what was
/// handed out, and whether it ended or was refused.
fn read_in(mut opener: impl Read, piece: usize) -> (Vec<u8>, bool) {
    let mut handed = Vec::new();
    let mut buffer = vec![0u8; piece];
    loop {
        match opener.read(&mut buffer) {
            Ok(0) => return (handed, true),
            Ok(read) => handed.extend_from_slice(&buffer[..read]),
            Err(error) => {
                assert_eq!(
                    error.kind(),
                    std::io::ErrorKind::InvalidData,
                    "{}",
                    atomos_error::said(&error)
                );
                return (handed, false);
            }
        }
    }
}

/// A number from up to eight bytes of `data` at `at`, little-endian.
fn number(data: &[u8], at: usize, bytes: usize) -> u64 {
    let mut value = [0u8; 8];
    let taken = data.get(at..).unwrap_or_default();
    let taken = &taken[..taken.len().min(bytes)];
    value[..taken.len()].copy_from_slice(taken);
    u64::from_le_bytes(value)
}

/// One run.
fn exercise(data: &[u8]) {
    let Some((&way, rest)) = data.split_first() else {
        return;
    };
    let piece = 1 + usize::from(rest.first().copied().unwrap_or(0)) * 523;
    let rest = rest.get(1..).unwrap_or_default();
    if way % 3 == 0 {
        opened_as_bytes(rest, piece);
        return;
    }
    // An object of up to four segments, the input's pattern repeated.
    let length = usize::try_from(number(rest, 0, 3) % (4 * SEGMENT as u64 + 2)).unwrap_or(0);
    let pattern = rest
        .get(3..)
        .filter(|pattern| !pattern.is_empty())
        .unwrap_or(b"-");
    let plain: Vec<u8> = pattern.iter().copied().cycle().take(length).collect();
    let (sealed, wrapped) = sealed(&plain, piece);
    let unwrapped = Unwrapped::new(&key(CALLER), &wrapped, b"fuzz").expect("unwrapped");
    if way % 3 == 1 {
        let changed = changed(&sealed, way, rest);
        let (handed, ended) = read_in(
            unwrapped.open(changed.as_slice()).expect("an opener"),
            piece,
        );
        if changed == sealed {
            assert!(ended);
            assert_eq!(handed, plain);
        } else {
            assert!(!ended, "a changed object opened");
            assert!(plain.starts_with(&handed));
        }
    } else {
        // A range of it, opened from the bytes its span names in the object
        // as the input changed it.
        let layout = Layout::of_plain(plain.len() as u64).expect("a layout");
        let start = number(rest, 3, 3) % (plain.len() as u64 + 1);
        let end = start + number(rest, 6, 3) % (plain.len() as u64 + 1 - start);
        let Some(span) = layout.span(start..end) else {
            assert!(start == end);
            return;
        };
        let holds = span.sealed();
        let holds = usize::try_from(holds.start).expect("small")
            ..usize::try_from(holds.end).expect("small");
        let changed = changed(&sealed, way, rest);
        let bytes = changed
            .get(holds.start..holds.end.min(changed.len()))
            .unwrap_or_default();
        let (handed, ended) = read_in(unwrapped.open_span(&span, bytes).expect("an opener"), piece);
        let part =
            &plain[usize::try_from(start).expect("small")..usize::try_from(end).expect("small")];
        if bytes == &sealed[holds] {
            assert!(ended);
            assert_eq!(handed, part);
        } else {
            assert!(!ended, "a changed span opened");
            assert!(part.starts_with(&handed));
        }
    }
}

/// The object `plain`, written in pieces of `piece`, with the layer its
/// opener checks applied as the product applies it -- each segment's
/// AES-256-GCM tag under the object's own key -- and that key sealed under
/// the caller's: so that the run's change, never the layer, decides what
/// the opener is handed.
fn sealed(plain: &[u8], piece: usize) -> (Vec<u8>, Vec<u8>) {
    let (mut writer, wrapped) = Sealer::new(&key(CALLER), b"fuzz", Vec::new()).expect("a writer");
    for chunk in plain.chunks(piece) {
        writer.write_all(chunk).expect("written");
    }
    (writer.finish().expect("sealed"), wrapped)
}

/// `rest` opened as an object under the key of the bytes `OBJECT`: refused,
/// or, where it opens, of a length the layout says an object has, as long
/// as the layout says.
fn opened_as_bytes(rest: &[u8], piece: usize) {
    let wrapped = seal::seal(&key(CALLER), &[OBJECT; 32], b"fuzz").expect("wrapped");
    let unwrapped = Unwrapped::new(&key(CALLER), &wrapped, b"fuzz").expect("unwrapped");
    let (handed, ended) = read_in(unwrapped.open(rest).expect("an opener"), piece);
    if ended {
        let layout = Layout::of_sealed(rest.len() as u64).expect("a length that opened");
        assert_eq!(layout.plain(), handed.len() as u64);
    }
    // Whatever the length, its layout is refused or seals to it.
    if let Ok(layout) = Layout::of_sealed(rest.len() as u64) {
        assert_eq!(layout.sealed(), rest.len() as u64);
        assert_eq!(Layout::of_plain(layout.plain()), Some(layout));
    }
    assert!(ended || handed.len() % SEGMENT == 0);
    // And any length a `u64` counts, with a range of it: its span lies
    // within the sealed object and holds the range and a tag a segment.
    if let Ok(layout) = Layout::of_sealed(number(rest, 0, 8)) {
        let start = number(rest, 8, 8) % layout.plain().max(1);
        let end = start
            .saturating_add(number(rest, 16, 3))
            .min(layout.plain());
        if let Some(span) = layout.span(start..end) {
            let holds = span.sealed();
            assert!(holds.end <= layout.sealed());
            assert!(holds.end - holds.start >= end - start + TAG as u64);
        }
    }
}

/// `sealed` changed as the input says: the way's upper bits pick the
/// change, the input's bytes its place.
fn changed(sealed: &[u8], way: u8, rest: &[u8]) -> Vec<u8> {
    let at = usize::try_from(number(rest, 3, 4)).unwrap_or(0);
    let segments: Vec<&[u8]> = sealed.chunks(SEALED_SEGMENT).collect();
    let one = at % segments.len();
    let other = (at / 7) % segments.len();
    match (way / 3) % 7 {
        0 => sealed.to_vec(),
        1 => {
            let mut changed = sealed.to_vec();
            let bit = at % (sealed.len() * 8);
            changed[bit / 8] ^= 1 << (bit % 8);
            changed
        }
        2 => sealed[..at % sealed.len()].to_vec(),
        3 => [sealed, &rest[..rest.len().min(17)]].concat(),
        4 => {
            let mut kept = segments.clone();
            kept.remove(one);
            kept.concat()
        }
        5 => {
            let mut swapped = segments.clone();
            swapped.swap(one, other);
            swapped.concat()
        }
        _ => {
            let mut repeated = segments.clone();
            repeated.insert(one, segments[one]);
            repeated.concat()
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
