// SPDX-License-Identifier: Apache-2.0

//! The object seal (`atomos_cryptography::object`) as a caller holds it: an
//! object of any length sealed and opened whole or in part, every way of
//! changing a sealed object refused, the wrapped key held to its caller's
//! key and its object's name, the layout's arithmetic, and a writer or a
//! reader that fails.

use std::io::{self, Read, Write};

use atomos_cryptography::object::{
    self, Error, Layout, SEALED_SEGMENT, SEGMENT, Sealer, TAG, Unwrapped, WRAPPED,
};
use atomos_cryptography::seal::{self, Shut};
use atomos_error::said;
use atomos_secret::{KEY, Key};
use proptest::prelude::*;

fn key(byte: u8) -> Key {
    Key::init_with_mut(|key| key.fill(byte))
}

/// `plain` sealed under a key of its own, wrapped under `key(1)` and bound
/// to `about`, written as `chunk` bytes at a time.
fn sealed_in(plain: &[u8], about: &[u8], chunk: usize) -> (Vec<u8>, Vec<u8>) {
    let (mut writer, wrapped) = Sealer::new(&key(1), about, Vec::new()).expect("a writer");
    for piece in plain.chunks(chunk.max(1)) {
        writer.write_all(piece).expect("written");
    }
    (writer.finish().expect("sealed"), wrapped)
}

fn seal_object(plain: &[u8]) -> (Vec<u8>, Vec<u8>) {
    sealed_in(plain, b"an object", 8191)
}

/// What opens of `sealed` under `wrapped`, read as `chunk` bytes at a
/// time, and how the reading ended.
fn opened_in(sealed: &[u8], wrapped: &[u8], chunk: usize) -> (Vec<u8>, Result<(), io::Error>) {
    let unwrapped = Unwrapped::new(&key(1), wrapped, b"an object").expect("unwrapped");
    let mut opener = unwrapped.open(sealed).expect("an opener");
    let mut gathered = Vec::new();
    let mut piece = vec![0u8; chunk.max(1)];
    loop {
        match opener.read(&mut piece) {
            Ok(0) => return (gathered, Ok(())),
            Ok(read) => gathered.extend_from_slice(&piece[..read]),
            Err(error) => return (gathered, Err(error)),
        }
    }
}

fn open_object(sealed: &[u8], wrapped: &[u8]) -> Result<Vec<u8>, io::Error> {
    let (opened, ended) = opened_in(sealed, wrapped, 4099);
    ended.map(|()| opened)
}

/// Whether `error` is the opener's refusal.
fn is_refusal(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::InvalidData
        && error
            .get_ref()
            .is_some_and(<dyn std::error::Error + Send + Sync>::is::<Shut>)
}

/// The lengths at a segment's edges: none, one, and around one, two and
/// three segments.
fn edges() -> Vec<usize> {
    let mut lengths = vec![0, 1, 2];
    for segments in 1..=3 {
        for less in [2, 1, 0] {
            lengths.push(segments * SEGMENT - less);
        }
        lengths.extend([segments * SEGMENT + 1, segments * SEGMENT + 2]);
    }
    lengths
}

fn counted(length: usize) -> Vec<u8> {
    (0..length)
        .map(|index| u8::try_from(index % 253).expect("below 253"))
        .collect()
}

/// Verifies: REQ-CRYPTO-1, REQ-CRYPTO-5. Technique: boundary (none,
/// one, two bytes, and two either side of one, two and three segments).
/// Oracle: relation (open(seal(x)) = x), specification (the sealed length is the
/// layout's).
#[test]
fn an_object_of_every_length_at_a_segment_s_edge_opens_as_it_was_sealed() {
    for length in edges() {
        let plain = counted(length);
        let (sealed, wrapped) = seal_object(&plain);
        assert_eq!(wrapped.len(), WRAPPED);
        let layout = Layout::of_plain(length as u64).expect("a layout");
        assert_eq!(sealed.len() as u64, layout.sealed(), "{length} bytes");
        assert_eq!(
            Layout::of_sealed(sealed.len() as u64),
            Ok(layout),
            "{length}"
        );
        assert_eq!(
            layout.segments(),
            (length as u64).div_ceil(SEGMENT as u64).max(1)
        );
        assert_eq!(
            open_object(&sealed, &wrapped).expect("opened"),
            plain,
            "{length}"
        );
    }
}

/// Verifies: REQ-CRYPTO-2. Technique: state-transition (the object cut at
/// every segment's end and inside its last, a segment dropped, two
/// swapped, one repeated, one after the last, the last segment's flag
/// turned by cutting a whole segment off). Oracle: specification (STREAM:
/// a segment opens at its own place with its own flag alone).
#[test]
fn an_object_cut_extended_or_reordered_at_any_segment_is_refused() {
    // Three whole segments and a fourth of 100 bytes.
    let plain = counted(3 * SEGMENT + 100);
    let (sealed, wrapped) = seal_object(&plain);
    let segment = |number: usize| {
        let start = number * SEALED_SEGMENT;
        &sealed[start..(start + SEALED_SEGMENT).min(sealed.len())]
    };
    let mut changed: Vec<(String, Vec<u8>)> = Vec::new();
    for cut in [
        0,
        TAG - 1,
        TAG,
        SEALED_SEGMENT,
        2 * SEALED_SEGMENT,
        3 * SEALED_SEGMENT,
    ] {
        changed.push((format!("cut at {cut}"), sealed[..cut].to_vec()));
    }
    changed.push((
        "its last byte cut".into(),
        sealed[..sealed.len() - 1].to_vec(),
    ));
    changed.push(("a byte after it".into(), [&sealed[..], &[0]].concat()));
    changed.push((
        "a segment after its last".into(),
        [&sealed[..], segment(0)].concat(),
    ));
    changed.push((
        "the second segment dropped".into(),
        [segment(0), segment(2), segment(3)].concat(),
    ));
    changed.push((
        "two segments swapped".into(),
        [segment(1), segment(0), segment(2), segment(3)].concat(),
    ));
    changed.push((
        "a segment repeated".into(),
        [segment(0), segment(0), segment(1), segment(2), segment(3)].concat(),
    ));
    changed.push((
        "the last segment dropped".into(),
        [segment(0), segment(1), segment(2)].concat(),
    ));
    // Taken from another object of the same length, under its own key.
    let (other, _) = seal_object(&plain);
    changed.push((
        "a segment of another object".into(),
        [segment(0), &other[SEALED_SEGMENT..]].concat(),
    ));
    for (what, bytes) in changed {
        let (handed, ended) = opened_in(&bytes, &wrapped, 65_000);
        let error = ended.expect_err(&what);
        assert!(is_refusal(&error), "{what}: {}", said(&error));
        // What was handed out before the refusal is the object's beginning,
        // segments whose tags were checked, and never more.
        assert!(plain.starts_with(&handed), "{what}");
        assert_eq!(handed.len() % SEGMENT, 0, "{what}");
    }
}

/// Verifies: REQ-CRYPTO-2. Technique: state-transition (a refusal, then
/// every read after it). Oracle: specification (`Opener`: after a refusal
/// nothing more is read).
#[test]
fn an_opener_refuses_every_read_after_its_first_refusal() {
    let (mut sealed, wrapped) = seal_object(&counted(SEGMENT + 5));
    sealed[3] ^= 0x20;
    let unwrapped = Unwrapped::new(&key(1), &wrapped, b"an object").expect("unwrapped");
    let mut opener = unwrapped.open(sealed.as_slice()).expect("an opener");
    let mut into = [0u8; 16];
    for _ in 0..3 {
        let error = opener.read(&mut into).expect_err("refused");
        assert!(is_refusal(&error), "{}", said(&error));
    }
    let said = format!("{opener:?}");
    assert!(
        said.starts_with("Opener { segment: 0, last: None, state: Refused"),
        "{said}"
    );
}

/// Verifies: REQ-CRYPTO-3. Technique: partition (another caller's key,
/// another name, a wrapping changed in any byte, one too short, one that
/// holds no key of an object's length). Oracle: specification (the seal
/// binds the key to its name, decision 0074's `seal`).
#[test]
fn a_wrapped_key_opens_under_its_caller_s_key_and_its_object_s_name_alone() {
    let (_, wrapped) = seal_object(b"an object's bytes");
    assert!(Unwrapped::new(&key(1), &wrapped, b"an object").is_ok());
    assert_eq!(
        Unwrapped::new(&key(2), &wrapped, b"an object").map(|_| ()),
        Err(Shut)
    );
    assert_eq!(
        Unwrapped::new(&key(1), &wrapped, b"another object").map(|_| ()),
        Err(Shut)
    );
    for at in 0..wrapped.len() {
        let mut changed = wrapped.clone();
        changed[at] ^= 0x01;
        assert_eq!(
            Unwrapped::new(&key(1), &changed, b"an object").map(|_| ()),
            Err(Shut),
            "byte {at}"
        );
    }
    assert_eq!(
        Unwrapped::new(&key(1), &wrapped[..WRAPPED - 1], b"an object").map(|_| ()),
        Err(Shut)
    );
    // Sealed by a holder of the caller's key, but not an object's key.
    let short = seal::seal(&key(1), &[7; KEY - 1], b"an object").expect("sealed");
    assert_eq!(
        Unwrapped::new(&key(1), &short, b"an object").map(|_| ()),
        Err(Shut)
    );
}

/// Verifies: REQ-CRYPTO-3, REQ-CRYPTO-1. Technique: state-transition (the
/// key wrapped again under a new caller's key and a new name). Oracle:
/// specification (the object's bytes stay as they are; the old wrapping
/// still holds under the old key alone).
#[test]
fn a_key_wrapped_again_opens_the_object_under_the_new_key_and_name_alone() {
    let plain = counted(SEGMENT + 3);
    let (sealed, wrapped) = seal_object(&plain);
    let unwrapped = Unwrapped::new(&key(1), &wrapped, b"an object").expect("unwrapped");
    let again = unwrapped.wrap(&key(9), b"renamed").expect("wrapped");
    assert_eq!(again.len(), WRAPPED);
    assert_eq!(
        Unwrapped::new(&key(1), &again, b"renamed").map(|_| ()),
        Err(Shut)
    );
    assert_eq!(
        Unwrapped::new(&key(9), &again, b"an object").map(|_| ()),
        Err(Shut)
    );
    let mut opened = Vec::new();
    Unwrapped::new(&key(9), &again, b"renamed")
        .expect("unwrapped")
        .open(sealed.as_slice())
        .expect("an opener")
        .read_to_end(&mut opened)
        .expect("opened");
    assert_eq!(opened, plain);
}

/// Verifies: REQ-CRYPTO-4. Technique: partition (one object sealed twice,
/// under one caller's key and name). Oracle: invariant (a key drawn for
/// each object: no two sealings share a key, so neither bytes nor
/// wrappings repeat, and neither key opens the other's object).
#[test]
fn every_object_is_sealed_under_a_key_of_its_own() {
    let plain = counted(100);
    let (first, first_wrapped) = seal_object(&plain);
    let (second, second_wrapped) = seal_object(&plain);
    assert_ne!(first, second);
    assert_ne!(first_wrapped, second_wrapped);
    let error = open_object(&first, &second_wrapped).expect_err("refused");
    assert!(is_refusal(&error), "{}", said(&error));
    assert_eq!(open_object(&first, &first_wrapped).expect("opened"), plain);
    let unwrapped = Unwrapped::new(&key(1), &first_wrapped, b"an object").expect("unwrapped");
    // Its key is never said.
    assert_eq!(
        format!("{unwrapped:?}"),
        "Unwrapped { key: SecretBox<[u8; 32]>(withheld) }"
    );
}

/// Verifies: REQ-CRYPTO-5. Technique: boundary (no sealed length, a
/// tag less one, a tag, a whole segment, a whole segment and a tag, and
/// one more, the largest a `u64` counts). Oracle: specification (the
/// frame's lengths: a segment's bytes and its tag, the last non-empty
/// after another).
#[test]
fn a_sealed_length_no_object_has_is_refused_and_every_other_says_its_object() {
    let tag = TAG as u64;
    let whole = SEALED_SEGMENT as u64;
    let segment = SEGMENT as u64;
    for refused in [0, 1, tag - 1, whole + 1, whole + tag, 2 * whole + tag] {
        assert_eq!(Layout::of_sealed(refused), Err(Shut), "{refused}");
    }
    for (sealed, plain, segments) in [
        (tag, 0, 1),
        (tag + 1, 1, 1),
        (whole, segment, 1),
        (whole + tag + 1, segment + 1, 2),
        (2 * whole, 2 * segment, 2),
    ] {
        let layout = Layout::of_sealed(sealed).expect("a layout");
        assert_eq!(
            (layout.plain(), layout.segments()),
            (plain, segments),
            "{sealed}"
        );
        assert_eq!(layout.sealed(), sealed);
        assert_eq!(Layout::of_plain(plain), Some(layout));
    }
    assert_eq!(
        format!("{:?}", Layout::of_plain(1).expect("a layout")),
        "Layout { plain: 1, segments: 1 }"
    );
    // The longest object: the longest sealed length, and one past it.
    let largest = Layout::of_sealed(u64::MAX).expect("a layout");
    assert_eq!(largest.sealed(), u64::MAX);
    assert_eq!(Layout::of_plain(largest.plain()), Some(largest));
    assert_eq!(Layout::of_plain(largest.plain() + 1), None);
    assert_eq!(Layout::of_plain(u64::MAX), None);
}

/// Verifies: REQ-CRYPTO-1, REQ-CRYPTO-5. Technique: boundary (a
/// range of nothing, one past the end, the first and last byte, one
/// segment exactly, across a segment's end, the whole). Oracle:
/// specification (the plaintext's slice).
#[test]
fn a_range_opens_from_the_segments_that_hold_it_alone() {
    let plain = counted(2 * SEGMENT + 10);
    let (sealed, wrapped) = seal_object(&plain);
    let layout = Layout::of_sealed(sealed.len() as u64).expect("a layout");
    assert_eq!(layout.span(5..5), None);
    assert_eq!(layout.span(0..plain.len() as u64 + 1), None);
    let segment = SEGMENT as u64;
    let whole = SEALED_SEGMENT as u64;
    let length = plain.len() as u64;
    for (range, holds) in [
        (0..1, 0..whole),
        (length - 1..length, 2 * whole..sealed.len() as u64),
        (segment..2 * segment, whole..2 * whole),
        (segment - 1..segment + 1, 0..2 * whole),
        (0..length, 0..sealed.len() as u64),
    ] {
        let span = layout.span(range.clone()).expect("a span");
        assert_eq!(span.sealed(), holds, "{range:?}");
        let unwrapped = Unwrapped::new(&key(1), &wrapped, b"an object").expect("unwrapped");
        let bytes = &sealed[usize::try_from(holds.start).expect("small")
            ..usize::try_from(holds.end).expect("small")];
        let mut opened = Vec::new();
        unwrapped
            .open_span(&span, bytes)
            .expect("an opener")
            .read_to_end(&mut opened)
            .expect("opened");
        let start = usize::try_from(range.start).expect("small");
        let end = usize::try_from(range.end).expect("small");
        assert_eq!(opened, plain[start..end], "{range:?}");
    }
}

/// Verifies: REQ-CRYPTO-2. Technique: state-transition (a span's bytes cut,
/// one byte too many, its segments taken from other places). Oracle: specification
/// (STREAM, and the span's bytes exactly).
#[test]
fn a_span_given_other_bytes_than_its_own_is_refused() {
    let plain = counted(3 * SEGMENT + 10);
    let (sealed, wrapped) = seal_object(&plain);
    let layout = Layout::of_sealed(sealed.len() as u64).expect("a layout");
    let unwrapped = Unwrapped::new(&key(1), &wrapped, b"an object").expect("unwrapped");
    let refused = |span: &object::Span, bytes: &[u8]| {
        let mut opened = Vec::new();
        let error = unwrapped
            .open_span(span, bytes)
            .expect("an opener")
            .read_to_end(&mut opened)
            .expect_err("refused");
        assert!(is_refusal(&error), "{}", said(&error));
    };
    let at = |range: std::ops::Range<usize>| &sealed[range];
    let whole = SEALED_SEGMENT;
    // The second and third segments.
    let middle = layout
        .span(SEGMENT as u64 + 1..3 * SEGMENT as u64 - 1)
        .expect("a span");
    assert_eq!(middle.sealed(), whole as u64..3 * whole as u64);
    refused(&middle, at(whole..3 * whole - 1));
    refused(&middle, at(whole..3 * whole + 1));
    refused(&middle, at(whole..2 * whole));
    refused(&middle, at(0..2 * whole));
    refused(&middle, at(2 * whole..sealed.len()));
    // The last segment, asked for as if a segment followed it.
    let last = layout
        .span(3 * SEGMENT as u64..3 * SEGMENT as u64 + 10)
        .expect("a span");
    let short = layout
        .span(2 * SEGMENT as u64..2 * SEGMENT as u64 + 10)
        .expect("a span");
    refused(&short, at(3 * whole..sealed.len()));
    refused(&last, at(2 * whole..3 * whole));
    let said = format!("{middle:?}");
    assert!(
        said.starts_with("Span { first: 1, last: 2, ends: false"),
        "{said}"
    );
}

/// Verifies: REQ-CRYPTO-2. Technique: state-transition (a span of a
/// layout longer or shorter than its object: its last segment read as not
/// the last, a whole segment read as the last, a skip past the segment's
/// end, fewer bytes than the span promised). Oracle: specification (the
/// final-segment flag, and a span's bytes exactly as promised).
#[test]
fn a_span_of_a_layout_other_than_its_object_s_is_refused_never_cut_short() {
    // The object: three whole segments and ten bytes.
    let plain = counted(3 * SEGMENT + 10);
    let (sealed, wrapped) = seal_object(&plain);
    let unwrapped = Unwrapped::new(&key(1), &wrapped, b"an object").expect("unwrapped");
    let whole = SEALED_SEGMENT;
    let segment = SEGMENT as u64;
    let read = |layout: Layout, range: std::ops::Range<u64>, bytes: &[u8]| {
        let span = layout.span(range).expect("a span");
        let mut handed = Vec::new();
        let ended = unwrapped
            .open_span(&span, bytes)
            .expect("an opener")
            .read_to_end(&mut handed);
        (handed, ended)
    };
    let longer = Layout::of_plain(4 * segment + 10).expect("a layout");
    let shorter = Layout::of_plain(2 * segment + 10).expect("a layout");
    for (what, layout, range, bytes) in [
        // The last segment, its flag asked for as a segment's before another.
        (
            "not the last",
            longer,
            3 * segment..3 * segment + 10,
            &sealed[3 * whole..],
        ),
        // A whole segment, its flag asked for as the last.
        (
            "the last",
            shorter,
            2 * segment..2 * segment + 10,
            &sealed[2 * whole..3 * whole],
        ),
        // The real last segment, of ten bytes, asked for more of it.
        (
            "longer",
            Layout::of_plain(3 * segment + 100).expect("a layout"),
            3 * segment + 5..3 * segment + 100,
            &sealed[3 * whole..],
        ),
        // And asked for bytes past its end.
        (
            "past it",
            Layout::of_plain(3 * segment + 100).expect("a layout"),
            3 * segment + 50..3 * segment + 60,
            &sealed[3 * whole..],
        ),
    ] {
        let (handed, ended) = read(layout, range, bytes);
        let error = ended.expect_err(what);
        assert!(is_refusal(&error), "{what}: {}", said(&error));
        assert_eq!(handed, Vec::<u8>::new(), "{what}");
    }
    // A layout shorter than the object, asked for what it holds, is handed
    // the object's own bytes: they are the object's, every tag checked.
    let (handed, ended) = read(
        Layout::of_plain(3 * segment + 8).expect("a layout"),
        3 * segment + 2..3 * segment + 8,
        &sealed[3 * whole..],
    );
    ended.expect("opened");
    assert_eq!(handed, plain[3 * SEGMENT + 2..3 * SEGMENT + 8]);
}

/// Verifies: REQ-CRYPTO-5. Technique: boundary (the first, a middle and the
/// last byte of the longest object a `u64` counts). Oracle: specification
/// (a segment's place is its number times a sealed segment's length, the
/// last ending where the object does).
#[test]
fn the_longest_object_s_spans_lie_within_it() {
    let layout = Layout::of_sealed(u64::MAX).expect("a layout");
    let whole = SEALED_SEGMENT as u64;
    let last = layout.segments() - 1;
    let end = layout.plain();
    assert_eq!(layout.span(0..1).expect("a span").sealed(), 0..whole);
    assert_eq!(
        layout.span(end - 1..end).expect("a span").sealed(),
        last * whole..u64::MAX
    );
    let segment = SEGMENT as u64;
    assert_eq!(
        layout
            .span((last - 1) * segment..(last - 1) * segment + 1)
            .expect("a span")
            .sealed(),
        (last - 1) * whole..last * whole
    );
}

/// A writer that takes `room` bytes and fails after them.
#[derive(Debug)]
struct Failing {
    room: usize,
    flushed: bool,
}

impl Write for Failing {
    fn write(&mut self, bytes: &[u8]) -> Result<usize, io::Error> {
        if self.room == 0 {
            return Err(io::Error::new(io::ErrorKind::StorageFull, "no room"));
        }
        let taken = bytes.len().min(self.room);
        self.room -= taken;
        Ok(taken)
    }

    fn flush(&mut self) -> Result<(), io::Error> {
        self.flushed = true;
        Ok(())
    }
}

/// Verifies: REQ-CRYPTO-1. Technique: fault-injection (the writer fails in
/// a segment and in the last). Oracle: specification (`Sealer`: a failed
/// write is said, and nothing is sealed after it).
#[test]
fn a_sealer_whose_writer_fails_says_so_and_seals_nothing_after_it() {
    let failing = Failing {
        room: SEGMENT,
        flushed: false,
    };
    let (mut writer, _) = Sealer::new(&key(1), b"an object", failing).expect("a writer");
    writer.write_all(&counted(SEGMENT)).expect("buffered");
    let error = writer.write_all(&[1]).expect_err("the writer failed");
    assert_eq!(error.kind(), io::ErrorKind::StorageFull);
    for _ in 0..2 {
        let error = writer.write(&[1]).expect_err("broken");
        assert_eq!(
            error.to_string(),
            "an earlier write failed, and the object is not sealed whole"
        );
        assert!(
            error
                .get_ref()
                .is_some_and(<dyn std::error::Error + Send + Sync>::is::<Error>)
        );
    }
    let said = format!("{writer:?}");
    assert!(
        said.starts_with("Sealer { segment: 0, buffered: "),
        "{said}"
    );
    assert!(said.contains("broken: true"), "{said}");
    let error = writer.finish().expect_err("broken");
    assert_eq!(
        error.to_string(),
        "an earlier write failed, and the object is not sealed whole"
    );
    // A writer that fails in the last segment fails its finish.
    let (mut writer, _) = Sealer::new(
        &key(1),
        b"an object",
        Failing {
            room: 3,
            flushed: false,
        },
    )
    .expect("a writer");
    writer.write_all(b"four").expect("buffered");
    assert_eq!(
        writer.finish().expect_err("no room").kind(),
        io::ErrorKind::StorageFull
    );
}

/// Verifies: REQ-CRYPTO-1. Technique: state-transition (writes of nothing,
/// a flush, a finish). Oracle: specification (a write of nothing seals
/// nothing; a flush and a finish reach the writer).
#[test]
fn a_sealer_flushes_its_writer_and_a_write_of_nothing_seals_nothing() {
    let (mut writer, wrapped) = Sealer::new(
        &key(1),
        b"an object",
        Failing {
            room: usize::MAX,
            flushed: false,
        },
    )
    .expect("a writer");
    assert_eq!(writer.write(&[]).expect("nothing"), 0);
    writer.flush().expect("flushed");
    let failing = writer.finish().expect("sealed");
    assert!(failing.flushed);
    assert_eq!(usize::MAX - failing.room, TAG);
    // A whole segment followed by a write of nothing is still the last.
    let (mut writer, _) = Sealer::new(&key(1), b"an object", Vec::new()).expect("a writer");
    writer.write_all(&counted(SEGMENT)).expect("buffered");
    assert_eq!(writer.write(&[]).expect("nothing"), 0);
    let sealed = writer.finish().expect("sealed");
    assert_eq!(sealed.len(), SEALED_SEGMENT);
    assert_eq!(wrapped.len(), WRAPPED);
}

/// A reader that hands `good` bytes over, interrupted before each, then
/// fails.
struct Interrupted<'a> {
    good: &'a [u8],
    interrupt: bool,
}

impl Read for Interrupted<'_> {
    fn read(&mut self, into: &mut [u8]) -> Result<usize, io::Error> {
        self.interrupt = !self.interrupt;
        if self.interrupt {
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        if self.good.is_empty() {
            return Err(io::Error::new(io::ErrorKind::ConnectionReset, "gone"));
        }
        let handed = into.len().min(self.good.len()).min(1000);
        into[..handed].copy_from_slice(&self.good[..handed]);
        self.good = &self.good[handed..];
        Ok(handed)
    }
}

/// Verifies: REQ-CRYPTO-1. Technique: fault-injection (a reader
/// interrupted before every read, then failing in the second segment).
/// Oracle: specification (`Opener`: an interrupted read is read again; the
/// input's error is handed on as it came, nothing is read after it, and
/// every read after it fails of its kind).
#[test]
fn an_opener_reads_through_interruptions_and_hands_on_its_input_s_failure() {
    let plain = counted(SEGMENT + 50);
    let (sealed, wrapped) = seal_object(&plain);
    let unwrapped = Unwrapped::new(&key(1), &wrapped, b"an object").expect("unwrapped");
    let mut opener = unwrapped
        .open(Interrupted {
            good: &sealed[..SEALED_SEGMENT + 20],
            interrupt: false,
        })
        .expect("an opener");
    let mut first = vec![0u8; SEGMENT];
    opener.read_exact(&mut first).expect("the first segment");
    assert_eq!(first, plain[..SEGMENT]);
    let error = opener.read(&mut [0u8; 8]).expect_err("failed");
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    // Every read after it fails of the input's kind, which is no refusal
    // of the object's bytes.
    for _ in 0..2 {
        let error = opener.read(&mut [0u8; 8]).expect_err("failed before");
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(said(&error), "an earlier read of the sealed object failed");
    }
    assert!(format!("{opener:?}").contains("state: Failed(ConnectionReset)"));
}

/// Verifies: REQ-CRYPTO-1, REQ-CRYPTO-4. Technique: partition (the
/// sealer's errors said, and the frame's constants). Oracle: specification
/// (each error's words; the policy's cipher, segment, tag, nonce and
/// wrapped key's lengths).
#[test]
fn the_sealer_s_errors_and_the_frame_s_constants_are_the_policy_s() {
    assert_eq!(
        Error::Unsealed.to_string(),
        "the object could not be sealed"
    );
    assert_eq!(object::CIPHER, "AES-256-GCM");
    assert_eq!((SEGMENT, TAG, object::NONCE, WRAPPED), (65_536, 16, 12, 60));
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-CRYPTO-1. Technique: property (any object up to three
    /// segments, half of them at a segment's edge, written and read in any
    /// pieces). Oracle: relation (open(seal(x)) = x).
    #[test]
    fn any_object_written_and_read_in_any_pieces_opens_as_it_was(
        length in prop_oneof![0..3 * SEGMENT + 3, prop::sample::select(edges())],
        written in 1..2 * SEGMENT,
        read in 1..2 * SEGMENT,
        seed in any::<u8>(),
    ) {
        let plain: Vec<u8> = counted(length).iter().map(|byte| byte ^ seed).collect();
        let (sealed, wrapped) = sealed_in(&plain, b"an object", written);
        let (opened, ended) = opened_in(&sealed, &wrapped, read);
        prop_assert!(ended.is_ok());
        prop_assert_eq!(opened, plain);
    }

    /// Verifies: REQ-CRYPTO-2. Technique: property (any one bit of any
    /// object flipped). Oracle: invariant (it is refused, and nothing of the
    /// changed segment is handed out).
    #[test]
    fn any_bit_flipped_is_refused_from_its_segment_on(
        length in 0..2 * SEGMENT + 40,
        bit in any::<prop::sample::Index>(),
    ) {
        let plain = counted(length);
        let (mut sealed, wrapped) = seal_object(&plain);
        let at = bit.index(sealed.len() * 8);
        sealed[at / 8] ^= 1 << (at % 8);
        let (handed, ended) = opened_in(&sealed, &wrapped, 9000);
        prop_assert!(ended.is_err_and(|error| is_refusal(&error)));
        prop_assert!(handed.len() <= at / 8 / SEALED_SEGMENT * SEGMENT);
        prop_assert!(plain.starts_with(&handed));
    }

    /// Verifies: REQ-CRYPTO-1, REQ-CRYPTO-5. Technique: property (any range
    /// of any object up to three segments). Oracle: specification (the
    /// plaintext's slice, opened from the span's bytes alone).
    #[test]
    fn any_range_opens_as_the_object_s_slice(
        length in 1..3 * SEGMENT + 3,
        start in any::<prop::sample::Index>(),
        span in any::<prop::sample::Index>(),
    ) {
        let plain = counted(length);
        let (sealed, wrapped) = seal_object(&plain);
        let start = start.index(length);
        let end = start + 1 + span.index(length - start);
        let layout = Layout::of_sealed(sealed.len() as u64).expect("a layout");
        let span = layout.span(start as u64..end as u64).expect("a span");
        let holds = span.sealed();
        let bytes = &sealed[usize::try_from(holds.start).expect("small")
            ..usize::try_from(holds.end).expect("small")];
        let unwrapped = Unwrapped::new(&key(1), &wrapped, b"an object").expect("unwrapped");
        let mut opened = Vec::new();
        unwrapped
            .open_span(&span, bytes)
            .expect("an opener")
            .read_to_end(&mut opened)
            .expect("opened");
        prop_assert_eq!(&opened[..], &plain[start..end]);
    }

    /// Verifies: REQ-CRYPTO-5. Technique: property (any range of any
    /// object's layout a `u64` counts). Oracle: invariant (the span lies
    /// within the sealed object, begins at a segment's start, and holds the
    /// range's bytes and a tag for each segment).
    #[test]
    fn any_span_of_any_layout_lies_within_its_sealed_object(
        sealed in any::<u64>(),
        start in any::<u64>(),
        length in any::<u64>(),
    ) {
        if let Ok(layout) = Layout::of_sealed(sealed) {
            let start = start % layout.plain().max(1);
            let end = start.saturating_add(1 + length % SEGMENT as u64 * 3).min(layout.plain());
            match layout.span(start..end) {
                None => prop_assert!(start >= end),
                Some(span) => {
                    let holds = span.sealed();
                    prop_assert!(holds.end <= layout.sealed());
                    prop_assert_eq!(holds.start % SEALED_SEGMENT as u64, 0);
                    prop_assert!(holds.end - holds.start >= end - start + TAG as u64);
                }
            }
        }
    }

    /// Verifies: REQ-CRYPTO-5. Technique: property (any sealed length).
    /// Oracle: invariant (a length is refused, or its layout seals to it
    /// and is the layout of what it holds).
    #[test]
    fn any_sealed_length_is_refused_or_round_trips(sealed in any::<u64>()) {
        if let Ok(layout) = Layout::of_sealed(sealed) {
            prop_assert_eq!(layout.sealed(), sealed);
            prop_assert_eq!(Layout::of_plain(layout.plain()), Some(layout));
        }
    }
}

/// Verifies: REQ-CRYPTO-4. Technique: scenario (a gibibyte sealed and
/// opened, a segment at a time, under each AEAD at 64 KiB and 1 MiB, and
/// through the codec). Oracle: observation (the time each takes; a
/// measurement, measurement 0335).
#[test]
#[ignore = "a measurement: run it with --ignored when the object seal's AEAD or its segment's length is chosen again"]
fn what_each_aead_and_segment_length_costs() {
    use std::time::Instant;

    use atomos_openssl::cipher::Cipher;
    use atomos_openssl::cipher_ctx::CipherCtx;

    /// A gibibyte, and in milliards of bytes.
    const TOTAL: usize = 1 << 30;
    const MILLIARDS: f64 = 1.073_741_824;
    let rounds = 5;
    let raw = [7u8; 32];
    let ciphers = [
        ("AES-256-GCM", Cipher::aes_256_gcm()),
        ("AES-256-GCM-SIV", Cipher::aes_256_gcm_siv()),
    ];
    for (cipher, fetched) in ciphers {
        let fetched = fetched.expect("a cipher");
        for segment in [64 * 1024, 1024 * 1024] {
            let input = vec![0x5a_u8; segment];
            let mut output = vec![0u8; segment];
            let mut rest = Vec::new();
            let mut tag = [0u8; 16];
            let mut seal_times = Vec::new();
            let mut open_times = Vec::new();
            for _ in 0..rounds {
                let mut context = CipherCtx::new().expect("a context");
                context
                    .encrypt_init(Some(&fetched), Some(&raw), None)
                    .expect("keyed");
                let started = Instant::now();
                for number in 0..(TOTAL / segment) as u64 {
                    let mut nonce = [0u8; 12];
                    nonce[3..11].copy_from_slice(&number.to_be_bytes());
                    context
                        .encrypt_init(None, None, Some(&nonce))
                        .expect("a nonce");
                    context
                        .cipher_update(&input, Some(&mut output))
                        .expect("sealed");
                    rest.clear();
                    context.cipher_final_vec(&mut rest).expect("final");
                    context.tag(&mut tag).expect("a tag");
                }
                seal_times.push(started.elapsed().as_secs_f64());
                // Opened: the tags are not checked against what was sealed
                // (the same input was sealed over and over), so the time is
                // the decryption's and the tag's computation, which a check
                // adds a comparison of 16 bytes to.
                let mut context = CipherCtx::new().expect("a context");
                context
                    .decrypt_init(Some(&fetched), Some(&raw), None)
                    .expect("keyed");
                let started = Instant::now();
                for number in 0..(TOTAL / segment) as u64 {
                    let mut nonce = [0u8; 12];
                    nonce[3..11].copy_from_slice(&number.to_be_bytes());
                    context
                        .decrypt_init(None, None, Some(&nonce))
                        .expect("a nonce");
                    context.set_tag(&tag).expect("a tag");
                    context
                        .cipher_update(&input, Some(&mut output))
                        .expect("opened");
                    rest.clear();
                    let _ = context.cipher_final_vec(&mut rest);
                }
                open_times.push(started.elapsed().as_secs_f64());
            }
            let rate = |seconds: &f64| MILLIARDS / seconds;
            println!(
                "{cipher}\t{} KiB\tseal GB/s {:?}\topen GB/s {:?}",
                segment / 1024,
                seal_times.iter().map(rate).collect::<Vec<_>>(),
                open_times.iter().map(rate).collect::<Vec<_>>()
            );
        }
    }
    // The codec itself, at the policy's segment: a gibibyte sealed into a
    // sink, and 256 MiB sealed and opened from memory.
    let plain = vec![0x5a_u8; 1 << 24];
    for _ in 0..rounds {
        let started = Instant::now();
        let (mut writer, _) = Sealer::new(&key(1), b"m", io::sink()).expect("a writer");
        for _ in 0..TOTAL / plain.len() {
            writer.write_all(&plain).expect("written");
        }
        writer.finish().expect("sealed");
        let sealing = started.elapsed().as_secs_f64();
        let (mut writer, wrapped) = Sealer::new(&key(1), b"m", Vec::new()).expect("a writer");
        for _ in 0..16 {
            writer.write_all(&plain).expect("written");
        }
        let sealed = writer.finish().expect("sealed");
        let unwrapped = Unwrapped::new(&key(1), &wrapped, b"m").expect("unwrapped");
        let started = Instant::now();
        let opened = io::copy(
            &mut unwrapped.open(sealed.as_slice()).expect("an opener"),
            &mut io::sink(),
        )
        .expect("opened");
        let opening = started.elapsed().as_secs_f64();
        assert_eq!(opened, 1 << 28);
        println!(
            "codec\t64 KiB\tseal GB/s {:.3}\topen GB/s {:.3}",
            MILLIARDS / sealing,
            MILLIARDS / 4.0 / opening
        );
    }
}
