// SPDX-License-Identifier: Apache-2.0

//! What the document's budget covers beside the decodes and the tables:
//! the bytes a token decodes to -- a string's escapes, a name's `#`
//! escapes, a dictionary's keys -- and the list of a stream's filters, each
//! reserved before it is allocated (REQ-PDF-5); and the work of walking an
//! array, which a reading does again for each level of nesting around it,
//! stopped by the work limit and by a stale request (REQ-PDF-6, REQ-PDF-9),
//! a stream whose filters were left unread so left undecoded.

mod common;

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use atomos_budget::{Budget, Cancellation, Limits as BudgetLimits, Reservation, Resource};
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::document::Document;
use atomos_pdf_syntax::object::{Array, Dictionary, Name, Object, Stream, String};

use common::{Place, Writer, codes, identifier, one_page, open};

/// The bytes of the budget every test's document is read under.
const WHOLE: u64 = 1 << 20;

/// A one-page file with object 4 written as `body`.
fn with_object(body: &str) -> Vec<u8> {
    let mut writer = Writer::new("1.7");
    one_page(&mut writer);
    writer.object(4, body);
    writer.table(
        &[
            (0, Place::Free),
            (1, Place::Written),
            (2, Place::Written),
            (3, Place::Written),
            (4, Place::Written),
        ],
        "/Size 5 /Root 1 0 R",
        20,
    );
    writer.finish()
}

/// `data` opened under a budget of [`WHOLE`] bytes, all of it but `room`
/// held by a reservation beside: what the next read may draw.
fn opened_with_room(data: &[u8], room: u64) -> (Document, Budget, Reservation) {
    let budget = Budget::new(BudgetLimits {
        bytes: WHOLE,
        work: u64::MAX,
    });
    let document = Document::read(data.to_vec(), Context::new(budget.clone(), Limits::DEFAULT))
        .expect("a file");
    let beside = budget
        .reserve(WHOLE - budget.drawn(Resource::Bytes) - room)
        .expect("the room left");
    (document, budget, beside)
}

/// Whether `document` said the budget's refusal of object 4.
fn refused_for_object_4(document: &Document) -> bool {
    document
        .context()
        .diagnostics()
        .kept()
        .iter()
        .any(|diagnostic| {
            diagnostic.code == Code::BudgetExhausted && diagnostic.object == Some(identifier(4))
        })
}

/// The most bytes beside a token's decoded ones that its value holds: the
/// record that shares them among its clones.
const RECORD: u64 = 64;

/// Reads object 4 of `data` by `read`, which gives, while what it read
/// lives, the bytes the budget holds: first with room to spare, to learn
/// what it holds -- the `decoded` bytes its text bounds and the record
/// sharing them -- then with exactly that room, and with one byte fewer.
/// With the room it is read, holds those bytes while it lives and gives
/// them back when it goes; a byte short it is refused and said.
fn holds_exactly(data: &[u8], decoded: u64, read: impl Fn(&Document) -> Option<u64>) {
    let (document, budget, beside) = opened_with_room(data, WHOLE / 2);
    let before = budget.drawn(Resource::Bytes);
    let held = read(&document).expect("read with room to spare") - before;
    assert!(
        (decoded..=decoded + RECORD).contains(&held),
        "{held} held for {decoded} decoded"
    );
    drop((document, beside));
    let (document, _, beside) = opened_with_room(data, held - 1);
    assert_eq!(read(&document), None, "refused a byte short");
    assert!(refused_for_object_4(&document));
    drop((document, beside));
    let (document, budget, beside) = opened_with_room(data, held);
    let before = budget.drawn(Resource::Bytes);
    assert_eq!(read(&document), Some(before + held), "held while it lives");
    assert_eq!(budget.drawn(Resource::Bytes), before, "given back");
    assert!(!codes(&document).contains(&Code::BudgetExhausted));
    drop(beside);
}

/// The bytes `document`'s budget holds now.
fn drawn(document: &Document) -> u64 {
    document.context().budget().drawn(Resource::Bytes)
}

/// Verifies: REQ-PDF-5. Technique: boundary value analysis (the room a
/// literal string with escapes is copied into, and a byte less). Oracle:
/// specification of REQ-PDF-5 (the bytes are reserved before the copy is
/// allocated, as many as the string's text and the record that shares
/// them, held while the string or a clone of it lives; refused, the string
/// is not read and the refusal is said of its object).
#[test]
fn a_literal_string_with_escapes_holds_its_bytes_of_the_budget() {
    let text = "line\\n".repeat(500);
    let data = with_object(&format!("({text})"));
    holds_exactly(&data, 3000, |document| {
        let string = document
            .cross_reference()
            .get::<String<'_>>(identifier(4))?;
        let clone = string.clone();
        assert_eq!(clone.as_bytes(), "line\n".repeat(500).as_bytes());
        Some(drawn(document))
    });
}

/// Verifies: REQ-PDF-5. Technique: boundary value analysis (the room a
/// text string's text takes -- a byte a character of ASCII in
/// `PDFDocEncoding` -- and a byte less). Oracle: specification of
/// REQ-PDF-5 (the text's bytes are reserved before they are allocated and
/// held while the text lives; refused, there is no text and the refusal is
/// said of the string's object).
#[test]
fn a_text_strings_text_holds_its_bytes_of_the_budget() {
    let data = with_object(&format!("({})", "Title ".repeat(500)));
    holds_exactly(&data, 3000, |document| {
        let string = document
            .cross_reference()
            .get::<String<'_>>(identifier(4))?;
        let text = string.text().ok()?;
        assert_eq!(text.as_str(), "Title ".repeat(500));
        Some(drawn(document))
    });
}

/// Verifies: REQ-PDF-5. Technique: boundary value analysis (the room a
/// hexadecimal string decodes into, half a byte a digit, and a byte less).
/// Oracle: specification of REQ-PDF-5, as above.
#[test]
fn a_hexadecimal_string_holds_its_bytes_of_the_budget() {
    let data = with_object(&format!("<{}4>", "41".repeat(1000)));
    holds_exactly(&data, 1001, |document| {
        let string = document
            .cross_reference()
            .get::<String<'_>>(identifier(4))?;
        assert_eq!(string.len(), 1001);
        assert_eq!(string.last(), Some(&0x40));
        Some(drawn(document))
    });
}

/// Verifies: REQ-PDF-5. Technique: boundary value analysis (the room a
/// name with `#` escapes is copied into, and a byte less). Oracle:
/// specification of REQ-PDF-5, as above.
#[test]
fn a_name_with_escapes_holds_its_bytes_of_the_budget() {
    let text = "A#42".repeat(400);
    let data = with_object(&format!("/{text}"));
    holds_exactly(&data, 1600, |document| {
        let name = document.cross_reference().get::<Name<'_>>(identifier(4))?;
        assert_eq!(&*name, "AB".repeat(400).as_bytes());
        Some(drawn(document))
    });
}

/// Verifies: REQ-PDF-5. Technique: boundary value analysis (a dictionary
/// whose key has `#` escapes, read with the room of its index and its
/// key, and a byte less). Oracle: specification of REQ-PDF-5 (the key's
/// bytes are held with the index; refused, the dictionary is not read and
/// the refusal is said).
#[test]
fn a_dictionary_s_escaped_key_is_held_with_its_index() {
    let key = "K#41".repeat(300);
    let data = with_object(&format!("<< /{key} 1 >>"));
    // The index's first room, sixteen entries of a name and an offset,
    // and the key's text: the record sharing the key's bytes beside.
    let index = 16 * u64::try_from(size_of::<(Name<'_>, usize)>()).expect("small");
    holds_exactly(&data, index + 1200, |document| {
        let dictionary = document
            .cross_reference()
            .get::<Dictionary<'_>>(identifier(4))?;
        assert_eq!(dictionary.get::<i32>("KA".repeat(300)), Some(1));
        Some(drawn(document))
    });
}

/// Verifies: REQ-PDF-5. Technique: boundary value analysis (a stream
/// naming 3,000 filters, decoded with a kilobyte of room for their list,
/// and with the room they need). Oracle: specification of REQ-PDF-5 (the
/// list is reserved as it is built; refused, nothing is decoded and the
/// refusal is said; with room, the stream decodes as its filters say and
/// the list's bytes come back).
#[test]
fn a_stream_s_list_of_filters_holds_its_bytes_of_the_budget() {
    let mut writer = Writer::new("1.7");
    one_page(&mut writer);
    let filters = "/AHx ".repeat(3000);
    writer.stream(4, &format!("/Filter [{filters}]"), b">");
    writer.table(
        &[
            (0, Place::Free),
            (1, Place::Written),
            (2, Place::Written),
            (3, Place::Written),
            (4, Place::Written),
        ],
        "/Size 5 /Root 1 0 R",
        20,
    );
    let file = writer.finish();
    let (document, budget, beside) = opened_with_room(&file, 1024);
    let stream = document
        .cross_reference()
        .get::<Stream<'_>>(identifier(4))
        .expect("the stream reads");
    assert_eq!(stream.filters().count(), 3000);
    let decoded = stream.decode(document.context(), None);
    assert!(decoded.is_exhausted());
    assert_eq!(decoded.bytes(), b"");
    assert!(codes(&document).contains(&Code::BudgetExhausted));
    drop((decoded, beside));
    let before = budget.drawn(Resource::Bytes);
    let decoded = stream.decode(document.context(), None);
    assert!(!decoded.is_exhausted());
    assert!(decoded.is_complete());
    assert_eq!(decoded.bytes(), b"");
    drop(decoded);
    assert_eq!(budget.drawn(Resource::Bytes), before);
}

/// Verifies: REQ-PDF-6, REQ-PDF-9. Technique: boundary value analysis
/// (a stream whose list of filters is walked with no work left, and with
/// the unit its walk takes), state transition (the request stale before
/// the decode). Oracle: specification of REQ-PDF-6 (a list the budget or
/// the request left unread is no list the file left out: the data stays
/// as the file holds it, incomplete, the work limit's refusal said and the
/// request's stop not; with the work, the data decodes).
#[test]
fn a_list_of_filters_left_unread_leaves_the_data_undecoded() {
    let mut writer = Writer::new("1.7");
    one_page(&mut writer);
    writer.stream(4, "/Filter [/AHx]", b"41>");
    writer.table(
        &[
            (0, Place::Free),
            (1, Place::Written),
            (2, Place::Written),
            (3, Place::Written),
            (4, Place::Written),
        ],
        "/Size 5 /Root 1 0 R",
        20,
    );
    let file = writer.finish();
    let decode = |budget: Budget, stale: Option<&Cancellation>| {
        let document = Document::read(file.clone(), Context::new(budget, Limits::DEFAULT))
            .expect("the file opens");
        let stream = document
            .cross_reference()
            .get::<Stream<'_>>(identifier(4))
            .expect("the stream reads");
        if let Some(cancellation) = stale {
            cancellation.advance();
        }
        let decoded = stream.decode(document.context(), None);
        (
            decoded.bytes().to_vec(),
            decoded.is_complete(),
            codes(&document),
        )
    };
    let whole = Budget::new(BudgetLimits::UNLIMITED);
    let (bytes, complete, _) = decode(whole.clone(), None);
    assert_eq!((bytes.as_slice(), complete), (&b"A"[..], true));
    let work = whole.drawn(Resource::Work);
    let before_decode = {
        let budget = Budget::new(BudgetLimits::UNLIMITED);
        let document = Document::read(file.clone(), Context::new(budget.clone(), Limits::DEFAULT))
            .expect("the file opens");
        assert!(
            document
                .cross_reference()
                .get::<Stream<'_>>(identifier(4))
                .is_some()
        );
        budget.drawn(Resource::Work)
    };
    assert!(before_decode < work, "the walk of the list spends work");
    let (bytes, complete, said) = decode(
        Budget::new(BudgetLimits {
            bytes: WHOLE,
            work: before_decode,
        }),
        None,
    );
    assert_eq!((bytes.as_slice(), complete), (&b"41>"[..], false));
    assert!(said.contains(&Code::BudgetExhausted));
    let (bytes, complete, _) = decode(Budget::new(BudgetLimits { bytes: WHOLE, work }), None);
    assert_eq!((bytes.as_slice(), complete), (&b"A"[..], true));
    let cancellation = Cancellation::new();
    let (bytes, complete, said) = decode(
        Budget::new(BudgetLimits::UNLIMITED).with_ticket(cancellation.ticket()),
        Some(&cancellation),
    );
    assert_eq!((bytes.as_slice(), complete), (&b"41>"[..], false));
    assert_eq!(said, []);
}

/// An array nested `levels` deep, each level holding `items` integers
/// before the level inside it: every level's bytes walked once for each
/// level around it.
fn nested_array(levels: usize, items: usize) -> std::string::String {
    let level = "100 ".repeat(items);
    format!(
        "{}{}",
        format!("[{level}").repeat(levels),
        "]".repeat(levels)
    )
}

/// Reads every level of `array` from the outside in; how many it read.
fn levels_read(array: &Array<'_>) -> usize {
    let mut read = 0;
    let mut current = array.clone();
    loop {
        read += 1;
        match current.items().last().and_then(|item| match item {
            atomos_pdf_syntax::object::MaybeReference::Direct(Object::Array(inner)) => Some(inner),
            _ => None,
        }) {
            Some(inner) => current = inner,
            None => return read,
        }
    }
}

/// Verifies: REQ-PDF-9. Technique: boundary value analysis (nested arrays
/// of levels over a kilobyte and of a few bytes, read whole with the work
/// their walks take, and with half of it). Oracle: specification of
/// decision 0254 (an array's walk spends a work unit for each kilobyte
/// begun, as a dictionary's does, so a reading that walks nested arrays
/// again for each level stops at the work limit, said of its object, with
/// the levels before it read, however small the levels).
#[test]
fn a_nested_array_is_stopped_by_the_work_limit() {
    // The level m from the inside of the large is 1,202 m bytes: its walk
    // spends at least m units, so the walks of all 32 at least 528; every
    // walk of the small spends a unit at least.
    for (items, least) in [(300, 528), (1, 32)] {
        let data = with_object(&nested_array(32, items));
        let whole = Budget::new(BudgetLimits::UNLIMITED);
        let document = Document::read(data.clone(), Context::new(whole.clone(), Limits::DEFAULT))
            .expect("a file");
        let opened = whole.drawn(Resource::Work);
        let array = document
            .cross_reference()
            .get::<Array<'_>>(identifier(4))
            .expect("the array");
        assert_eq!(levels_read(&array), 32);
        let walked = whole.drawn(Resource::Work) - opened;
        assert!(walked > least, "{items}: {walked}");
        assert!(!codes(&document).contains(&Code::BudgetExhausted));
        let budget = Budget::new(BudgetLimits {
            bytes: u64::MAX,
            work: opened + walked / 2,
        });
        let document =
            Document::read(data, Context::new(budget.clone(), Limits::DEFAULT)).expect("a file");
        let array = document
            .cross_reference()
            .get::<Array<'_>>(identifier(4))
            .expect("the array");
        let read = levels_read(&array);
        assert!(read > 1 && read < 32, "{items}: {read}");
        assert!(refused_for_object_4(&document));
        assert!(budget.drawn(Resource::Work) <= budget.limits().work);
    }
}

/// Verifies: REQ-PDF-6. Technique: state transition (nested arrays, large
/// and small, read while their request is current, then walked further
/// once it is stale). Oracle: specification of REQ-PDF-6 (the walk of an
/// array checks the request when it spends its work, so a stale request
/// stops it at the next level; a stale request is the request's, not the
/// document's, and nothing is said).
#[test]
fn a_nested_array_is_stopped_by_a_stale_request() {
    for items in [300, 1] {
        let data = with_object(&nested_array(32, items));
        let cancellation = Cancellation::new();
        let budget = Budget::new(BudgetLimits::UNLIMITED).with_ticket(cancellation.ticket());
        let document = Document::read(data, Context::new(budget, Limits::DEFAULT)).expect("a file");
        let array = document
            .cross_reference()
            .get::<Array<'_>>(identifier(4))
            .expect("the array");
        let _ = cancellation.advance();
        assert_eq!(
            levels_read(&array),
            1,
            "{items}: the level inside is not walked again"
        );
        assert!(!codes(&document).contains(&Code::BudgetExhausted));
    }
}

/// A one-page file with object 4 a stream of `dictionary` and `data`.
fn with_stream(dictionary: &str, data: &[u8]) -> Vec<u8> {
    let mut writer = Writer::new("1.7");
    one_page(&mut writer);
    writer.stream(4, dictionary, data);
    writer.table(
        &[
            (0, Place::Free),
            (1, Place::Written),
            (2, Place::Written),
            (3, Place::Written),
            (4, Place::Written),
        ],
        "/Size 5 /Root 1 0 R",
        20,
    );
    writer.finish()
}

/// Verifies: REQ-PDF-5, REQ-PDF-9. Technique: boundary value analysis (a
/// stream naming one filter in a list: the work its decode spends).
/// Oracle: specification of decision 0254 (the list is walked once for
/// the decode, a unit for the kilobyte begun, never walked again to count
/// it first).
#[test]
fn a_decode_walks_its_list_of_filters_once() {
    let file = with_stream("/Filter [/AHx]", b"41>");
    let document = open(&file).expect("a file");
    let stream = document
        .cross_reference()
        .get::<Stream<'_>>(identifier(4))
        .expect("the stream reads");
    let work = document.context().budget().drawn(Resource::Work);
    let decoded = stream.decode(document.context(), None);
    assert_eq!((decoded.bytes(), decoded.is_complete()), (&b"A"[..], true));
    assert_eq!(
        document.context().budget().drawn(Resource::Work),
        work + 1,
        "one walk of the list"
    );
}

/// Verifies: REQ-PDF-7. Technique: equivalence partitioning (a list of
/// filters whose first name the specification does not define). Oracle:
/// specification of decision 0254 (an unknown name is said and left out,
/// and the filters after it run: the data is no stop's).
#[test]
fn an_unknown_filter_is_said_and_the_others_run() {
    let file = with_stream("/Filter [/NoSuch /AHx]", b"41>");
    let document = open(&file).expect("a file");
    let stream = document
        .cross_reference()
        .get::<Stream<'_>>(identifier(4))
        .expect("the stream reads");
    let decoded = stream.decode(document.context(), None);
    assert_eq!(decoded.bytes(), b"A");
    assert!(codes(&document).contains(&Code::FilterUnknown));
    assert!(!codes(&document).contains(&Code::BudgetExhausted));
}

/// Verifies: REQ-PDF-5, REQ-PDF-6. Technique: state transition (a
/// stream decoded again and again while another thread's readings of the
/// same document are refused by its budget). Oracle: invariant (a stop
/// belongs to the reading it stopped: every decode of the stream, which
/// nothing stopped, is whole, however often the other thread is refused
/// meanwhile).
#[test]
fn another_thread_s_stop_leaves_a_decode_whole() {
    let mut writer = Writer::new("1.7");
    one_page(&mut writer);
    writer.stream(4, "/Filter [/AHx]", b"41>");
    writer.object(5, &format!("({})", "\\n".repeat(2000)));
    writer.table(
        &[
            (0, Place::Free),
            (1, Place::Written),
            (2, Place::Written),
            (3, Place::Written),
            (4, Place::Written),
            (5, Place::Written),
        ],
        "/Size 6 /Root 1 0 R",
        20,
    );
    let (document, _, beside) = opened_with_room(&writer.finish(), 1024);
    let refusals = AtomicU64::new(0);
    let done = AtomicBool::new(false);
    // The decodes that came back cut: counted, so that a failure ends the
    // other thread too rather than leaving it to run.
    let cut = std::thread::scope(|scope| {
        scope.spawn(|| {
            // Ordering: Relaxed -- a stop flag that is only polled and publishes no data: on
            // seeing it this thread only stops, reading nothing written before it.
            while !done.load(Ordering::Relaxed) {
                if document
                    .cross_reference()
                    .get::<String<'_>>(identifier(5))
                    .is_none()
                {
                    // Ordering: Relaxed -- a count whose own value is all that is read; the
                    // read-modify-write loses none, and no other data is published through it.
                    refusals.fetch_add(1, Ordering::Relaxed);
                }
            }
        });
        // Ordering: Relaxed -- only the count's own value is read, to wait for a first
        // refusal; no other data is published through it.
        while refusals.load(Ordering::Relaxed) == 0 {
            std::thread::yield_now();
        }
        let cut = (0..2000)
            .filter(|_| {
                document
                    .cross_reference()
                    .get::<Stream<'_>>(identifier(4))
                    .map(|stream| stream.decode(document.context(), None))
                    .is_none_or(|decoded| decoded.bytes() != b"A" || !decoded.is_complete())
            })
            .count();
        // Ordering: Relaxed -- a stop flag that publishes no data: the other thread only
        // stops on seeing it, and the scope's join orders what follows.
        done.store(true, Ordering::Relaxed);
        cut
    });
    assert_eq!(cut, 0, "decodes cut by the other thread's stops");
    // Ordering: Relaxed -- the count is read once the scope has joined its thread, which
    // orders every increment before this load.
    assert!(refusals.load(std::sync::atomic::Ordering::Relaxed) > 1);
    drop(beside);
}

/// Verifies: REQ-PDF-5. Technique: boundary value analysis (an inline
/// image's dictionary of a document's content stream, with an escaped
/// string and an escaped name, read with no room, and with room to
/// spare; and with no work left). Oracle: specification of REQ-PDF-5 (its
/// index and its tokens' bytes are held of the document's budget while it
/// lives and given back after; refused, it is not read and the refusal
/// is said; its walk spends the document's work).
#[test]
fn an_inline_image_dictionary_is_held_to_its_document_s_budget() {
    let bytes = format!("/W 1 /N#41me ({}) ID x", "\\n".repeat(400));
    let room = |bytes: u64, work: u64| {
        Context::new(Budget::new(BudgetLimits { bytes, work }), Limits::DEFAULT)
    };
    let refused = room(64, u64::MAX);
    assert!(Dictionary::read_inline(bytes.as_bytes(), &refused).is_none());
    assert!(
        refused
            .diagnostics()
            .kept()
            .iter()
            .any(|diagnostic| diagnostic.code == Code::BudgetExhausted)
    );
    let spare = room(WHOLE, u64::MAX);
    let (dictionary, _) =
        Dictionary::read_inline(bytes.as_bytes(), &spare).expect("read with room");
    assert_eq!(
        dictionary
            .get::<String<'_>>("NAme")
            .map(|string| string.as_bytes().len()),
        Some(400)
    );
    assert!(spare.budget().drawn(Resource::Bytes) >= 400);
    assert_eq!(spare.budget().drawn(Resource::Work), 1, "its walk");
    drop(dictionary);
    assert_eq!(spare.budget().drawn(Resource::Bytes), 0, "given back");
    let tired = room(WHOLE, 0);
    assert!(Dictionary::read_inline(bytes.as_bytes(), &tired).is_none());
}

/// Verifies: REQ-PDF-5, REQ-PDF-16. Technique: state transition (an
/// object stream whose list of members the budget refuses part of, read,
/// then read again once the room is there). Oracle: specification of
/// decision 0254 (a stream whose reading a stop cut is never kept: once
/// the room is there, every member reads).
#[test]
fn an_object_stream_cut_by_a_refusal_is_read_again_whole() {
    let mut writer = Writer::new("1.5");
    one_page(&mut writer);
    let members: Vec<(u32, &str)> = (100..140).map(|number| (number, "1")).collect();
    writer.object_stream(20, &members);
    let mut entries = vec![
        (0, Place::Free),
        (1, Place::Written),
        (2, Place::Written),
        (3, Place::Written),
        (20, Place::Written),
    ];
    entries.extend((0..40).map(|member| (100 + member, Place::Member { stream: 20, member })));
    let at = writer.cross_reference_stream(200, &entries, "/Size 201 /Root 1 0 R");
    writer.end(at);
    let file = writer.finish();
    let (document, _, beside) = opened_with_room(&file, 1500);
    assert_eq!(
        document.cross_reference().get::<i32>(identifier(139)),
        None,
        "the list cut"
    );
    assert!(codes(&document).contains(&Code::BudgetExhausted));
    drop(beside);
    assert_eq!(
        document.cross_reference().get::<i32>(identifier(139)),
        Some(1),
        "read again"
    );
    assert_eq!(
        document.cross_reference().get::<i32>(identifier(100)),
        Some(1)
    );
}

/// Verifies: REQ-PDF-2. Technique: equivalence partitioning (a dictionary
/// of more keys than are searched in their order, a key written twice).
/// Oracle: specification of decision 0254 (the first occurrence of a key
/// stands, however its index is sorted).
#[test]
fn the_first_of_a_key_written_twice_stands_in_a_large_dictionary() {
    let keys: Vec<std::string::String> = (0..30)
        .map(|index| format!("/K{index:02} {index}"))
        .collect();
    let body = format!("<< /A 1 {} /A 2 /A 3 >>", keys.join(" "));
    let document = open(&with_object(&body)).expect("a file");
    let dictionary = document
        .cross_reference()
        .get::<Dictionary<'_>>(identifier(4))
        .expect("a dictionary");
    assert_eq!(dictionary.get::<i32>("A"), Some(1));
    assert_eq!(dictionary.len(), 31);
    assert_eq!(
        dictionary
            .entries()
            .filter(|(key, _)| AsRef::<[u8]>::as_ref(key) == b"A")
            .count(),
        1
    );
}

/// Verifies: REQ-PDF-6. Technique: state transition (a stream whose list
/// of filters is an object of its own, the request stale before the
/// decode loads it). Oracle: specification of REQ-PDF-6 (the load the
/// request stopped is the decode's own stop: the data stays as the file
/// holds it, incomplete, and the request's stop is no diagnostic).
#[test]
fn a_list_of_filters_whose_load_a_stale_request_stopped_leaves_the_data_undecoded() {
    let mut writer = Writer::new("1.7");
    one_page(&mut writer);
    writer.stream(4, "/Filter 5 0 R", b"41>");
    writer.object(5, "[/AHx]");
    writer.table(
        &[
            (0, Place::Free),
            (1, Place::Written),
            (2, Place::Written),
            (3, Place::Written),
            (4, Place::Written),
            (5, Place::Written),
        ],
        "/Size 6 /Root 1 0 R",
        20,
    );
    let file = writer.finish();
    let whole = open(&file).expect("a file");
    let stream = whole
        .cross_reference()
        .get::<Stream<'_>>(identifier(4))
        .expect("the stream");
    assert_eq!(stream.decode(whole.context(), None).bytes(), b"A");
    let cancellation = Cancellation::new();
    let budget = Budget::new(BudgetLimits::UNLIMITED).with_ticket(cancellation.ticket());
    let document =
        Document::read(file, Context::new(budget, Limits::DEFAULT)).expect("the file opens");
    let stream = document
        .cross_reference()
        .get::<Stream<'_>>(identifier(4))
        .expect("the stream");
    cancellation.advance();
    let decoded = stream.decode(document.context(), None);
    assert_eq!(
        (decoded.bytes(), decoded.is_complete()),
        (&b"41>"[..], false)
    );
    assert_eq!(codes(&document), []);
}

/// Verifies: REQ-PDF-5, REQ-PDF-246. Technique: equivalence partitioning
/// (a refusal on this thread, and one on another thread reading the same
/// document). Oracle: specification (`Context::refusals`: a reader tells
/// its own refusal from an absence; another thread's -- drawing another
/// page -- is no refusal of its reads).
#[test]
fn a_refusal_on_another_thread_is_not_this_threads() {
    let data = with_object("(a string with an escape\\n to copy)");
    let (document, _, beside) = opened_with_room(&data, 0);
    let before = document.context().refusals();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let there = document.context().refusals();
            assert!(
                document
                    .cross_reference()
                    .get::<String<'_>>(identifier(4))
                    .is_none()
            );
            assert_eq!(document.context().refusals(), there + 1);
        });
    });
    assert!(refused_for_object_4(&document));
    assert_eq!(document.context().refusals(), before);
    assert!(
        document
            .cross_reference()
            .get::<String<'_>>(identifier(4))
            .is_none()
    );
    assert_eq!(document.context().refusals(), before + 1);
    drop(beside);
}
