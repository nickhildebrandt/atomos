// SPDX-License-Identifier: Apache-2.0

//! The vocabulary of what the syntax tolerated and refused, as a journal
//! and a person read it (CONTRIBUTING section 6a: nothing silent), and the
//! limits a document is read with.

use std::collections::BTreeSet;
use std::fmt::Write;
use std::sync::Arc;

use atomos_budget::{Cancelled, Exhausted, Resource, Stop};
use atomos_pdf_syntax::context::Limits;
use atomos_pdf_syntax::diagnostic::{Class, Code, Diagnostic, Diagnostics, MOST_DIAGNOSTICS};
use atomos_pdf_syntax::object::ObjectIdentifier;
use atomos_pdf_syntax::{Bytes, Error, Locked, SecurityHandler};
use proptest::prelude::{Just, Strategy, prop_assert_eq, proptest};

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

/// Verifies: REQ-PDF-2, REQ-PDF-45. Technique: equivalence partitioning
/// (with a cause and a glyph, each alone and both, and a count of glyphs).
/// Oracle: specification (the diagnostic's words name its cause after what
/// its code says, and the glyph of a font program, or how many more it
/// concerns, after its object; none names anything of the document's
/// content).
#[test]
fn a_diagnostic_says_the_cause_beneath_its_code_and_the_glyph_it_concerns() {
    let caused = Diagnostic::new(Code::FontProgramBroken)
        .because("head's unitsPerEm lies outside 16 to 16384");
    assert_eq!(
        caused.to_string(),
        "pdf-font-program-broken (repaired): a font's embedded program could not be read; \
         a substitute draws its glyphs (head's unitsPerEm lies outside 16 to 16384)"
    );
    let glyph = Diagnostic::new(Code::FontGlyphBroken)
        .of(ObjectIdentifier::new(5, 0))
        .of_glyph(36);
    assert_eq!(
        glyph.to_string(),
        "pdf-font-glyph-broken (ignored): a glyph's outline broke off where it was read or \
         drawn; what it drew before stands, object 5 0, glyph 36"
    );
    assert_eq!((glyph.glyph, glyph.cause), (Some(36), None));
    assert_eq!((caused.glyph, caused.cause.is_some()), (None, true));
    let counted = Diagnostic::new(Code::FontGlyphRelocated)
        .of(ObjectIdentifier::new(5, 0))
        .of_glyphs(4984);
    assert_eq!(
        counted.to_string(),
        "pdf-font-glyph-relocated (repaired): a TrueType program's loca does not give a glyph \
         its data; the glyph was read by its own length, object 5 0, 4984 more glyphs"
    );
    assert_eq!((counted.glyph, counted.glyphs), (None, Some(4984)));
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
    let diagnostic = Diagnostic::new(Code::FontGlyphRelocated)
        .because("its loca entries descend")
        .of(ObjectIdentifier::new(12, 3))
        .of_glyph(7)
        .of_glyphs(2)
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
    let last = Diagnostic::new(Code::FilterBroken)
        .at(u64::try_from(MOST_DIAGNOSTICS).expect("a small bound"));
    diagnostics.record(last);
    diagnostics.record(Diagnostic::new(Code::PredictorBroken));
    assert_eq!(diagnostics.not_kept(), 1, "after the last kept: counted");
    diagnostics.record(Diagnostic::new(Code::FilterUnknown));
    diagnostics.record(first);
    let kept = diagnostics.kept();
    assert_eq!(kept.len(), MOST_DIAGNOSTICS);
    assert_eq!(kept.first(), Some(&Diagnostic::new(Code::FilterUnknown)));
    assert!(!kept.contains(&last));
    assert_eq!(
        diagnostics.not_kept(),
        3,
        "before the last kept: kept, and the last's two recordings counted"
    );
}

/// The distinct diagnostics the order property records: half again as
/// many as are kept, at offsets in an order unlike the catalogue's.
fn past_the_bound() -> Vec<Diagnostic> {
    let codes = [
        Code::ValueUnreadable,
        Code::FilterBroken,
        Code::HeaderMissing,
    ];
    (0..MOST_DIAGNOSTICS * 3 / 2)
        .map(|index| {
            let offset = u64::try_from(index.wrapping_mul(7919) % 10_007).expect("a small offset");
            Diagnostic::new(codes[index % codes.len()]).at(offset)
        })
        .collect()
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-PDF-207, REQ-PDF-2. Technique: property (the
    /// recordings of more distinct diagnostics than are kept, each made
    /// one to three times, in a drawn order). Oracle: specification (the
    /// first `MOST_DIAGNOSTICS` in the catalogue's order are kept, and the
    /// recordings of the others are counted, whatever the order; without
    /// it, which are kept is the order of arrival, as two threads make it).
    #[test]
    fn past_the_bound_the_same_diagnostics_are_kept_in_any_order(
        recordings in proptest::collection::vec(1_u64..4, MOST_DIAGNOSTICS * 3 / 2)
            .prop_flat_map(|times| {
                let mut each = Vec::new();
                for (diagnostic, times) in past_the_bound().into_iter().zip(times) {
                    for _ in 0..times {
                        each.push(diagnostic);
                    }
                }
                Just(each).prop_shuffle()
            }),
    ) {
        let diagnostics = Diagnostics::new();
        for diagnostic in &recordings {
            diagnostics.record(*diagnostic);
        }
        let mut distinct = past_the_bound();
        distinct.sort_unstable();
        let (first, rest) = distinct.split_at(MOST_DIAGNOSTICS);
        prop_assert_eq!(diagnostics.kept(), first);
        let rest: BTreeSet<Diagnostic> = rest.iter().copied().collect();
        let others = recordings.iter().filter(|each| rest.contains(each)).count();
        prop_assert_eq!(diagnostics.not_kept(), u64::try_from(others).expect("a count"));
    }
}

/// Verifies: REQ-PDF-220. Technique: equivalence partitioning. Oracle:
/// specification (the refusal names the handler of a form atomos does not
/// read, and why an encrypted document stayed closed).
#[test]
fn every_refusal_says_why() {
    assert_eq!(
        Error::Encrypted(SecurityHandler::Standard).to_string(),
        "the document is encrypted with the standard security handler, in a form atomos does \
         not read"
    );
    assert_eq!(
        Error::Locked(Locked::PasswordNeeded).to_string(),
        "the document is encrypted, and a password opens it"
    );
    assert_eq!(
        Error::Locked(Locked::PermissionsForged).to_string(),
        "the document is encrypted, and its permissions were changed after it was encrypted, \
         so it is not opened"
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
    assert_eq!(limits.nesting(), 64);
    assert_eq!(limits.stream_limit(0), limits.stream_floor());
    assert_eq!(limits.stream_limit(953), limits.stream_floor());
    assert_eq!(limits.stream_limit(954), 954 * 1100);
    assert_eq!(limits.stream_limit(976_128), 976_128 * 1100);
    assert_eq!(limits.stream_limit(976_129), limits.stream_bytes());
    assert_eq!(limits.stream_limit(usize::MAX), limits.stream_bytes());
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

/// Verifies: REQ-PDF-9. Technique: boundary (each limit asked below its
/// default, at it, and above it, up to the largest value its type holds).
/// Oracle: specification (the defaults are ceilings: a reader tightens a
/// limit and never lifts it past its default; PostScript's procedures
/// nest as deep as the objects do).
#[test]
fn a_limit_tightens_to_its_ceiling_and_no_further_up() {
    let ceiling = Limits::DEFAULT;
    for (below, at, above) in [(3, 64, 65), (1, 64, usize::MAX)] {
        assert_eq!(ceiling.with_nesting(below).nesting(), below);
        assert_eq!(ceiling.with_nesting(at).nesting(), 64);
        assert_eq!(ceiling.with_nesting(above).nesting(), 64);
    }
    assert_eq!(ceiling.with_sections(2).sections(), 2);
    assert_eq!(ceiling.with_sections(4096).sections(), 4096);
    assert_eq!(ceiling.with_sections(4097).sections(), 4096);
    assert_eq!(ceiling.with_stream_bytes(1).stream_bytes(), 1);
    assert_eq!(ceiling.with_stream_bytes(1 << 30).stream_bytes(), 1 << 30);
    assert_eq!(ceiling.with_stream_bytes(u64::MAX).stream_bytes(), 1 << 30);
    assert_eq!(ceiling.with_stream_ratio(1).stream_ratio(), 1);
    assert_eq!(ceiling.with_stream_ratio(1101).stream_ratio(), 1100);
    assert_eq!(ceiling.with_stream_floor(0).stream_floor(), 0);
    assert_eq!(
        ceiling.with_stream_floor((1 << 20) + 1).stream_floor(),
        1 << 20
    );
    let tightened = ceiling.with_nesting(3).with_nesting(10);
    assert_eq!(
        tightened.nesting(),
        3,
        "a tightened limit is not loosened again"
    );
    assert_eq!(
        atomos_pdf_syntax::postscript::NESTING,
        ceiling.nesting(),
        "procedures nest as deep as objects"
    );
}
