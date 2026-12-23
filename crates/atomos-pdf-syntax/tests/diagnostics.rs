// SPDX-License-Identifier: Apache-2.0

//! The vocabulary of what the syntax tolerated and refused, as a journal
//! and a person read it (CONTRIBUTING section 6a: nothing silent), and the
//! limits a document is read with.

use std::fmt::Write;
use std::sync::Arc;

use atomos_budget::{Cancelled, Exhausted, Resource, Stop};
use atomos_pdf_syntax::context::Limits;
use atomos_pdf_syntax::diagnostic::{Class, Code, Diagnostic, Diagnostics, MOST_DIAGNOSTICS};
use atomos_pdf_syntax::object::ObjectIdentifier;
use atomos_pdf_syntax::{Bytes, Error, SecurityHandler};

/// Verifies: REQ-PDF-2. Technique: equivalence partitioning (with and
/// without an object and an offset). Oracle: specification (the
/// diagnostic's words name its identifier, class, object and offset and
/// nothing of the document's content).
#[test]
fn a_diagnostic_says_its_code_class_object_and_offset() {
    let bare = Diagnostic::new(Code::SectionCycle);
    assert_eq!(
        bare.to_string(),
        "pdf-section-cycle (ignored): the cross-reference chain revisits a section; the walk stopped"
    );
    let placed = Diagnostic::new(Code::StreamLengthWrong)
        .of(ObjectIdentifier::new(12, 3))
        .at(4096);
    assert_eq!(
        placed.to_string(),
        "pdf-stream-length-wrong (repaired): a stream's /Length does not end at endstream; \
         the keyword was searched for, object 12 3, at byte 4096"
    );
    assert_eq!(Code::BudgetExhausted.to_string(), "pdf-budget-exhausted");
}

/// A sink that takes `room` bytes and refuses the rest.
struct Refusing {
    room: usize,
}

impl Write for Refusing {
    fn write_str(&mut self, text: &str) -> std::fmt::Result {
        self.room = self.room.checked_sub(text.len()).ok_or(std::fmt::Error)?;
        Ok(())
    }
}

/// Verifies: REQ-PDF-2. Technique: fault injection (a sink that refuses
/// at every place of the words). Oracle: the contract of
/// `std::fmt::Display` (the sink's error is passed on, never swallowed).
#[test]
fn a_sink_s_refusal_is_passed_on_wherever_it_comes() {
    let diagnostic = Diagnostic::new(Code::StreamLengthWrong)
        .of(ObjectIdentifier::new(12, 3))
        .at(4096);
    let length = diagnostic.to_string().len();
    for room in 0..length {
        assert!(
            write!(Refusing { room }, "{diagnostic}").is_err(),
            "room {room}"
        );
    }
    assert!(write!(Refusing { room: length }, "{diagnostic}").is_ok());
}

/// Verifies: REQ-PDF-2. Technique: equivalence partitioning (one code of
/// each class). Oracle: the catalogue's classes (docs/pdf/diagnostics.md).
#[test]
fn each_class_has_its_word() {
    let words: Vec<&str> = [
        Class::Repaired,
        Class::Ignored,
        Class::Exhausted,
        Class::Unsupported,
    ]
    .into_iter()
    .map(Class::word)
    .collect();
    assert_eq!(words, ["repaired", "ignored", "exhausted", "unsupported"]);
    assert_eq!(Code::TrailerChosen.class(), Class::Repaired);
    assert_eq!(Code::FilterBroken.class(), Class::Ignored);
    assert_eq!(Code::NestingTooDeep.class(), Class::Exhausted);
    assert_eq!(Code::ExternalStream.class(), Class::Unsupported);
}

/// Verifies: REQ-PDF-9. Technique: boundary value analysis. Oracle:
/// invariant (a deviation met twice is kept once; past
/// `MOST_DIAGNOSTICS` they are counted, not kept).
#[test]
fn diagnostics_are_kept_once_and_counted_past_their_bound() {
    let diagnostics = Diagnostics::new();
    let first = Diagnostic::new(Code::FilterBroken).at(1);
    diagnostics.record(first);
    diagnostics.record(first);
    assert_eq!(diagnostics.kept(), [first]);
    assert!(diagnostics.contains(Code::FilterBroken));
    assert!(!diagnostics.contains(Code::FilterUnknown));
    for offset in 2..=u64::try_from(MOST_DIAGNOSTICS).expect("a small bound") {
        diagnostics.record(Diagnostic::new(Code::FilterBroken).at(offset));
    }
    assert_eq!(diagnostics.kept().len(), MOST_DIAGNOSTICS);
    assert_eq!(diagnostics.not_kept(), 0);
    diagnostics.record(Diagnostic::new(Code::FilterUnknown));
    diagnostics.record(first);
    assert_eq!(diagnostics.kept().len(), MOST_DIAGNOSTICS);
    assert_eq!(diagnostics.not_kept(), 1);
}

/// Verifies: REQ-PDF-8. Technique: equivalence partitioning. Oracle:
/// specification (the refusal names the handler and the row that builds
/// it, M22.189).
#[test]
fn every_refusal_says_why() {
    assert_eq!(
        Error::Encrypted(SecurityHandler::Standard).to_string(),
        "the document is encrypted with the standard security handler, and atomos reads no \
         encrypted document yet (M22.189)"
    );
    assert_eq!(
        SecurityHandler::PublicKey.to_string(),
        "a public-key security handler"
    );
    assert_eq!(
        SecurityHandler::Other.to_string(),
        "a security handler the specification does not define"
    );
    assert_eq!(
        Error::NoCatalogue.to_string(),
        "the file holds no document catalogue, not even after a scan of its objects"
    );
    let stop = Stop::Cancelled(Cancelled {
        generation: 1,
        current: 2,
    });
    assert_eq!(Error::from(stop), Error::Stopped(stop));
    let exhausted = Error::Stopped(Stop::Exhausted(Exhausted {
        resource: Resource::Work,
        asked: 1,
        available: 0,
    }));
    assert!(
        exhausted
            .to_string()
            .starts_with("the document's structure was not read")
    );
}

/// Verifies: REQ-PDF-5. Technique: boundary value analysis. Oracle: the
/// requirement's thresholds (a stream decodes to at most its ratio times
/// its size, at least the floor, at most the absolute bound).
#[test]
fn a_streams_limit_is_its_ratio_between_floor_and_ceiling() {
    let limits = Limits::default();
    assert_eq!(limits, Limits::DEFAULT);
    assert_eq!(limits.nesting, 64);
    assert_eq!(limits.stream_limit(0), limits.stream_floor);
    assert_eq!(limits.stream_limit(953), limits.stream_floor);
    assert_eq!(limits.stream_limit(954), 954 * 1100);
    assert_eq!(limits.stream_limit(976_128), 976_128 * 1100);
    assert_eq!(limits.stream_limit(976_129), limits.stream_bytes);
    assert_eq!(limits.stream_limit(usize::MAX), limits.stream_bytes);
}

/// Verifies: REQ-PDF-1. Technique: equivalence partitioning. Oracle:
/// invariant (a file's bytes are held once, however they arrive).
#[test]
fn a_files_bytes_arrive_owned_or_shared() {
    let owned = Bytes::from(b"%PDF".to_vec());
    let shared = Bytes::from(Arc::new(*b"%PDF"));
    assert_eq!(owned.as_ref(), shared.as_ref());
    assert_eq!(format!("{owned:?}"), "Bytes(4)");
}
