// SPDX-License-Identifier: Apache-2.0

//! One document read from several threads at once: eight threads, started
//! together, each reading every object of the document in an order of its
//! own, read the objects and leave the diagnostics that one thread
//! reading alone does (REQ-PDF-207). Three documents: one whose
//! cross-reference data the repair rebuilt when it was opened; one whose
//! cross-reference stream names members of compressed object streams and
//! six entries that do not hold their objects, so that the threads decode
//! the same object stream and meet the wrong entries at once; and
//! upstream's `issue83.pdf` (hayro `tests/pdfs/load/` at abc33a272b, in
//! `tests/fixtures/repair/`), a file of a real producer. Upstream:
//! hayro-syntax `tests/concurrency.rs` at main d59db69 (`object_streams`,
//! `xref_repair`), whose readers each checked the objects they read
//! against the objects' own `/V`; here every object is held to the
//! reading of one thread alone, and the diagnostics too.

mod common;

use std::fmt::Write as _;
use std::sync::{Barrier, LazyLock};

use atomos_pdf_syntax::diagnostic::Diagnostic;
use atomos_pdf_syntax::object::ObjectIdentifier;
use proptest::prelude::{Just, Strategy, prop_assert_eq, proptest};

use common::{Place, Writer, deflated, identifier, one_page, open, syntax_of};

/// The threads that read one document at once, as many as upstream's
/// test starts.
const THREADS: usize = 8;

/// The bytes of blank space each object stream holds after its members:
/// an inflate long enough that the threads ask for a stream while
/// another decodes it.
const PADDING: usize = 1 << 18;

/// Numbers no object of either document has: each reading resolves them
/// to nothing, and says so.
const MISSING: [u32; 2] = [900, 901];

/// Each object as its PDF syntax shows it, by identifier, in identifier
/// order; none where the object is not read.
type Objects = Vec<(ObjectIdentifier, Option<String>)>;

/// A document's bytes, the identifiers every reading reads, and the
/// reading of one thread alone, in identifier order.
struct Subject {
    data: Vec<u8>,
    identifiers: Vec<ObjectIdentifier>,
    objects: Objects,
    kept: Vec<Diagnostic>,
}

impl Subject {
    /// `data` opened and read by this thread alone.
    fn of(data: Vec<u8>) -> Self {
        let document = open(&data).expect("the document");
        let mut identifiers = document.cross_reference().identifiers();
        identifiers.extend(MISSING.iter().map(|number| identifier(*number)));
        identifiers.sort_unstable();
        let objects = identifiers
            .iter()
            .map(|identifier| (*identifier, syntax_of(&document, *identifier)))
            .collect();
        let kept = document.context().diagnostics().kept();
        Self {
            data,
            identifiers,
            objects,
            kept,
        }
    }
}

/// Object stream `number` holding `members`, each a `<< /V n >>` of its
/// own number, and then `PADDING` bytes of blank space, the whole
/// deflated.
fn deflated_object_stream(writer: &mut Writer, number: u32, members: std::ops::Range<u32>) {
    let mut header = String::new();
    let mut body = String::new();
    for member in members.clone() {
        write!(header, "{member} {} ", body.len()).expect("write to a string");
        write!(body, "<< /V {member} >> ").expect("write to a string");
    }
    body.push_str(&" ".repeat(PADDING));
    let first = header.len();
    let count = members.len();
    writer.stream(
        number,
        &format!("/Type /ObjStm /N {count} /First {first} /Filter /FlateDecode"),
        &deflated(format!("{header}{body}").as_bytes()),
    );
}

/// A file without cross-reference data, which the repair rebuilds when
/// it is opened: a page, an object written twice, a stream whose
/// `/Length` is wrong, and two deflated object streams of twelve members
/// each.
fn repaired_on_opening() -> Vec<u8> {
    let mut writer = Writer::new("1.5");
    one_page(&mut writer);
    writer.object(4, "1");
    writer.object(4, "2");
    writer.raw(b"5 0 obj\n<< /Length 99 >>\nstream\nq Q\nendstream\nendobj\n");
    deflated_object_stream(&mut writer, 10, 100..112);
    deflated_object_stream(&mut writer, 11, 112..124);
    writer.raw(b"trailer\n<< /Root 1 0 R >>\n%%EOF\n");
    writer.finish()
}

/// A file whose cross-reference stream names the members of two deflated
/// object streams, and objects 20 to 29, of which 20 to 25 at the file's
/// header, as upstream's test makes six entries wrong: the first read of
/// any of them repairs.
fn indexed_with_wrong_entries() -> Vec<u8> {
    let mut writer = Writer::new("1.5");
    one_page(&mut writer);
    deflated_object_stream(&mut writer, 10, 100..112);
    deflated_object_stream(&mut writer, 11, 112..124);
    let mut entries = vec![
        (0, Place::Free),
        (1, Place::Written),
        (2, Place::Written),
        (3, Place::Written),
        (10, Place::Written),
        (11, Place::Written),
    ];
    for (stream, members) in [(10, 100..112_u32), (11, 112..124)] {
        entries.extend(
            members
                .zip(0..)
                .map(|(number, member)| (number, Place::Member { stream, member })),
        );
    }
    for number in 20..30 {
        writer.object(number, &format!("<< /V {number} >>"));
        entries.push((
            number,
            if number < 26 {
                Place::At(2)
            } else {
                Place::Written
            },
        ));
    }
    let at = writer.cross_reference_stream(12, &entries, "/Size 124 /Root 1 0 R");
    writer.end(at);
    writer.finish()
}

static REPAIRED: LazyLock<Subject> = LazyLock::new(|| Subject::of(repaired_on_opening()));
static INDEXED: LazyLock<Subject> = LazyLock::new(|| Subject::of(indexed_with_wrong_entries()));
static ISSUE_83: LazyLock<Subject> = LazyLock::new(|| {
    Subject::of(std::fs::read("tests/fixtures/repair/issue83.pdf").expect("the fixture"))
});

/// `subject` opened once and read by one thread for each of `orders`,
/// all started together: the objects each thread read, in identifier
/// order, and the diagnostics kept once all are done.
fn read_together(
    subject: &Subject,
    orders: &[Vec<ObjectIdentifier>],
) -> (Vec<Objects>, Vec<Diagnostic>) {
    let document = open(&subject.data).expect("the document");
    let barrier = Barrier::new(orders.len());
    let read = std::thread::scope(|scope| {
        let readers: Vec<_> = orders
            .iter()
            .map(|order| {
                let (document, barrier) = (&document, &barrier);
                scope.spawn(move || {
                    barrier.wait();
                    let mut objects: Objects = order
                        .iter()
                        .map(|identifier| (*identifier, syntax_of(document, *identifier)))
                        .collect();
                    objects.sort_unstable_by_key(|(identifier, _)| *identifier);
                    objects
                })
            })
            .collect();
        readers
            .into_iter()
            .map(|reader| reader.join().expect("a reading thread"))
            .collect()
    });
    (read, document.context().diagnostics().kept())
}

/// An order of reading for each thread, each every identifier of
/// `subject` shuffled.
fn orders(subject: &Subject) -> impl Strategy<Value = Vec<Vec<ObjectIdentifier>>> {
    proptest::collection::vec(Just(subject.identifiers.clone()).prop_shuffle(), THREADS)
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-PDF-207, REQ-PDF-2. Technique: property (orders of
    /// reading drawn for eight threads started together on one document
    /// whose table the repair rebuilt when it was opened). Oracle:
    /// relation (a document reads the same objects and keeps the same
    /// diagnostics whichever thread reads it, in whichever order: the
    /// reading of one thread alone, in identifier order; the seed fixes
    /// the orders, not the threads' interleaving).
    #[test]
    fn eight_threads_read_a_repaired_document_as_one_thread_does(orders in orders(&REPAIRED)) {
        let (read, kept) = read_together(&REPAIRED, &orders);
        for objects in &read {
            prop_assert_eq!(objects, &REPAIRED.objects);
        }
        prop_assert_eq!(kept, REPAIRED.kept.clone());
    }

    /// Verifies: REQ-PDF-207, REQ-PDF-2. Technique: property (orders of
    /// reading drawn for eight threads started together on one document
    /// whose compressed object streams they decode at once and whose six
    /// wrong entries they meet at once, the first of which repairs).
    /// Oracle: relation (as above: every object has one answer in one
    /// open, whatever order it is read in, and each choice is said once,
    /// as the module promises; the reading of one thread alone, in
    /// identifier order).
    #[test]
    fn eight_threads_that_meet_wrong_entries_read_as_one_thread_does(orders in orders(&INDEXED)) {
        let (read, kept) = read_together(&INDEXED, &orders);
        for objects in &read {
            prop_assert_eq!(objects, &INDEXED.objects);
        }
        prop_assert_eq!(kept, INDEXED.kept.clone());
    }

    /// Verifies: REQ-PDF-207. Technique: property (orders of reading drawn
    /// for eight threads started together on upstream's `issue83.pdf`).
    /// Oracle: relation (as above: the reading of one thread alone, in
    /// identifier order).
    #[test]
    fn eight_threads_read_upstreams_issue_83_as_one_thread_does(orders in orders(&ISSUE_83)) {
        let (read, kept) = read_together(&ISSUE_83, &orders);
        for objects in &read {
            prop_assert_eq!(objects, &ISSUE_83.objects);
        }
        prop_assert_eq!(kept, ISSUE_83.kept.clone());
    }
}
