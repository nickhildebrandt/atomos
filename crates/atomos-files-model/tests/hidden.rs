// SPDX-License-Identifier: GPL-3.0-or-later

//! GIO's `.hidden` list, read from bytes: its lines taken as GIO takes
//! them, the bounds on what is read and on what is built, the one-name
//! scan's answer the same as the set's, however the reader hands its bytes,
//! and the names hidden by themselves.

use std::collections::{BTreeSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::io::{self, BufReader, Read};
use std::os::unix::ffi::OsStrExt as _;

use atomos_files_model::hidden::{LONGEST_FILE, MOST_NAMES, Scan, by_name, list, scanned};
use proptest::prelude::*;

/// The names of the list `text`, in the order of their bytes.
fn hidden_names(text: &[u8]) -> Vec<OsString> {
    list(text).names().map(OsStr::to_owned).collect()
}

/// `count` lines `n00000` to `n<count - 1>`, each ended by a line feed.
fn hidden_lines(count: usize) -> Vec<u8> {
    (0..count)
        .flat_map(|at| format!("n{at:05}\n").into_bytes())
        .collect()
}

/// Verifies: REQ-SEC-288. Technique: partition. Oracle: specification.
///
/// A list's names are its lines as GIO's `read_hidden_file` takes them
/// (from memory: GLib's source could not be read where this was written),
/// byte for byte, the last without a line feed; a line that cannot name an
/// entry passed over. Inputs: equivalence partitioning of lines -- empty,
/// with a slash, a carriage return kept, bytes of no encoding, a last line
/// unended, a name twice. Judged by: the names against the lines written.
#[test]
fn hidden_names_are_the_list_s_lines_that_can_name_an_entry() {
    let names = hidden_names(b"a\n\nb/c\nd\r\n\xff\xfe\nlast");
    let expected: Vec<OsString> = [&b"a"[..], &b"d\r"[..], &b"last"[..], &b"\xff\xfe"[..]]
        .into_iter()
        .map(|bytes| OsStr::from_bytes(bytes).to_owned())
        .collect();
    assert_eq!(names, expected);
    assert_eq!(list(&b"twice\ntwice\n"[..]).len(), 1, "a name held once");
    assert!(list(&b""[..]).is_empty());
}

/// Verifies: REQ-SEC-288. Technique: boundary. Oracle: specification.
///
/// A line of `NAME_MAX` bytes is a name, one of a byte more is none -- held
/// to no more than its bound, whatever its length -- and a list of
/// [`LONGEST_FILE`] bytes is read whole, one of a byte more passed over
/// from the line the bound cuts, that line too. Inputs: boundary values --
/// lines of 255 and 256 bytes, alone and among names, a long line before a
/// name, and lists of the byte bound and one byte past it. Judged by: the
/// names taken and whether the rest was passed over.
#[test]
fn a_line_longer_than_a_name_and_bytes_past_the_list_s_bound_are_passed_over() {
    let longest = "x".repeat(255);
    let longer = "y".repeat(256);
    assert_eq!(hidden_names(longest.as_bytes()), [OsString::from(&longest)]);
    assert!(list(longer.as_bytes()).is_empty());
    let among = format!("a\n{longer}\n{longest}\nb");
    assert_eq!(
        hidden_names(among.as_bytes()),
        [
            OsString::from("a"),
            OsString::from("b"),
            OsString::from(&longest)
        ]
    );
    let far = "z".repeat(1 << 16);
    assert_eq!(
        hidden_names(format!("{far}\nc").as_bytes()),
        [OsString::from("c")]
    );
    let mut text = vec![b'\n'; LONGEST_FILE - 3];
    text.extend_from_slice(b"end");
    let whole = list(text.as_slice());
    assert_eq!((whole.len(), whole.passed_over()), (1, false), "read whole");
    text.push(b's');
    let cut = list(text.as_slice());
    assert_eq!(
        (cut.len(), cut.passed_over()),
        (0, true),
        "the cut line too"
    );
    assert_eq!(
        scanned(text.as_slice(), OsStr::new("ends")),
        Scan::PassedOver
    );
}

/// Verifies: REQ-SEC-288. Technique: boundary. Oracle: specification.
///
/// A list gives at most [`MOST_NAMES`] names, duplicates counted, and says
/// it passed over the rest (codequality-r20-1). Inputs: boundary values --
/// the bound's count of names and one more, and the bound's count of one
/// name and one more. Judged by: the names taken, whether the rest was
/// passed over, and the scan of a name before the bound, at it and past it.
#[test]
fn a_list_gives_at_most_its_bound_of_names() {
    let at = list(hidden_lines(MOST_NAMES).as_slice());
    assert_eq!((at.len(), at.passed_over()), (MOST_NAMES, false));
    let past = hidden_lines(MOST_NAMES + 1);
    let taken = list(past.as_slice());
    assert_eq!((taken.len(), taken.passed_over()), (MOST_NAMES, true));
    let last = format!("n{:05}", MOST_NAMES - 1);
    let beyond = format!("n{MOST_NAMES:05}");
    assert!(taken.holds(OsStr::new(&last)) && !taken.holds(OsStr::new(&beyond)));
    assert_eq!(scanned(past.as_slice(), OsStr::new("n00000")), Scan::Named);
    assert_eq!(scanned(past.as_slice(), OsStr::new(&last)), Scan::Named);
    assert_eq!(
        scanned(past.as_slice(), OsStr::new(&beyond)),
        Scan::PassedOver
    );
    assert_eq!(
        scanned(hidden_lines(MOST_NAMES).as_slice(), OsStr::new(&beyond)),
        Scan::Unnamed
    );
    let same = b"one\n".repeat(MOST_NAMES + 1);
    let once = list(same.as_slice());
    assert_eq!(
        (once.len(), once.passed_over()),
        (1, true),
        "duplicates count"
    );
}

/// Verifies: REQ-SEC-288. Technique: partition. Oracle: specification.
///
/// A name is hidden by itself where it starts with a dot or ends with `~`,
/// as GIO's `standard::is-hidden` and `standard::is-backup` say. Inputs:
/// equivalence partitioning of names. Judged by: GIO's two rules.
#[test]
fn a_name_is_hidden_by_its_leading_dot_or_trailing_tilde() {
    assert!(by_name(OsStr::new(".a")));
    assert!(by_name(OsStr::new("a~")));
    assert!(!by_name(OsStr::new("a.b~c")));
    assert!(!by_name(OsStr::new("")));
}

/// A reader of a list that hands out its parts in turn, each a piece of
/// the list's bytes or a failure of the kind given, and then its end.
struct Faulty(VecDeque<Result<&'static [u8], io::ErrorKind>>);

impl Read for Faulty {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self.0.pop_front() {
            None => Ok(0),
            Some(Err(kind)) => Err(io::Error::from(kind)),
            Some(Ok(mut bytes)) => bytes.read(buffer),
        }
    }
}

/// A buffered reader of `parts`, small enough that each part is read alone.
fn faulty(parts: &[Result<&'static [u8], io::ErrorKind>]) -> BufReader<Faulty> {
    BufReader::with_capacity(8, Faulty(parts.iter().copied().collect()))
}

/// Verifies: REQ-SEC-288. Technique: fault-injection. Oracle: specification.
///
/// A read of a list that is interrupted is tried again, and the list is
/// read on as though nothing happened; a read that fails otherwise ends the
/// list with the names ended before it -- the line it cut, and all after,
/// not taken, and nothing said passed over, for no bound was met. Inputs:
/// fault injection -- an interruption between two lines, and a failure in
/// the middle of a line. Judged by: the names taken, the one-name scan's
/// answers and whether the rest was passed over.
#[test]
fn an_interrupted_read_goes_on_and_a_failed_one_ends_the_list() {
    let interrupted = [
        Ok(&b"a\n"[..]),
        Err(io::ErrorKind::Interrupted),
        Ok(&b"b\n"[..]),
    ];
    let read = list(faulty(&interrupted));
    let names: Vec<&OsStr> = read.names().collect();
    assert_eq!(
        (names, read.passed_over()),
        (vec![OsStr::new("a"), OsStr::new("b")], false)
    );
    assert_eq!(scanned(faulty(&interrupted), OsStr::new("b")), Scan::Named);
    let failed = [Ok(&b"a\nb"[..]), Err(io::ErrorKind::Other), Ok(&b"c\n"[..])];
    let read = list(faulty(&failed));
    let names: Vec<&OsStr> = read.names().collect();
    assert_eq!((names, read.passed_over()), (vec![OsStr::new("a")], false));
    assert_eq!(scanned(faulty(&failed), OsStr::new("c")), Scan::Unnamed);
    assert_eq!(scanned(faulty(&failed), OsStr::new("a")), Scan::Named);
}

/// A line of a list: mostly short, of few bytes, so that names repeat and
/// lines are empty or slashed, and now and then longer than a name.
fn hidden_line() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        8 => proptest::collection::vec(prop_oneof![Just(b'a'), Just(b'/'), Just(b'\r')], 0..4),
        1 => proptest::collection::vec(Just(b'a'), 250..300),
    ]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-SEC-288. Technique: property. Oracle: relation.
    ///
    /// The one name's scan answers as the set built from the same list
    /// does, for every line and one more name, and the set and the scan are
    /// the same however few bytes the reader hands at a time. Inputs: lists
    /// of up to twice the bound's lines, short and long, read whole and
    /// through a buffer of 1 to 7 bytes, so that lines straddle its fills.
    /// Judged by: the scan against the set, and the set against the one
    /// read whole.
    #[test]
    fn the_scan_of_one_name_answers_as_the_set(
        lines in proptest::collection::vec(hidden_line(), 0..2 * MOST_NAMES + 2),
        asked in proptest::collection::vec(prop_oneof![Just(b'a'), Just(b'\r')], 1..4),
        capacity in 1_usize..8,
    ) {
        let text = lines.join(&b'\n');
        let set = list(text.as_slice());
        prop_assert_eq!(&list(BufReader::with_capacity(capacity, text.as_slice())), &set);
        let distinct: BTreeSet<&Vec<u8>> = lines.iter().chain(std::iter::once(&asked)).collect();
        for name in distinct {
            let name = OsStr::from_bytes(name);
            let expected = if set.holds(name) {
                Scan::Named
            } else if set.passed_over() {
                Scan::PassedOver
            } else {
                Scan::Unnamed
            };
            prop_assert_eq!(scanned(text.as_slice(), name), expected);
        }
        // Through the small buffer for the name asked alone: a scan of a
        // name of none reads the list to its end or its bound.
        let asked = OsStr::from_bytes(&asked);
        prop_assert_eq!(
            scanned(BufReader::with_capacity(capacity, text.as_slice()), asked),
            scanned(text.as_slice(), asked)
        );
    }
}
