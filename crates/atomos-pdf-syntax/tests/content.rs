// SPDX-License-Identifier: Apache-2.0

//! The operations of a content stream (ISO 32000-2 section 7.8.2): every
//! operator of Annex A by its keyword, the operands before it, the bytes
//! each operation was read from, the leniencies `content` names, inline
//! images and their end, and where a reading stops. Two properties: any
//! bytes are read to an end, the operations' bytes rising, apart and
//! within the stream; and operations written as content read back to
//! themselves, each from the bytes it was written to.

mod common;

use atomos_pdf_syntax::content::{MOST_OPERANDS, Operations, Operator, Stop};
use atomos_pdf_syntax::object::Object;
use proptest::prelude::*;

/// An operation as a test compares it: its operator, its operands shown,
/// its bytes.
#[derive(Debug, Clone, PartialEq)]
struct ReadOperation {
    operator: Operator,
    operands: Vec<String>,
    bytes: std::ops::Range<usize>,
}

/// Every operation of `stream`, and where the reading stopped.
fn operations_read(stream: &[u8]) -> (Vec<ReadOperation>, Option<Stop>) {
    let context = common::context();
    let mut operations = Operations::new(stream, &context);
    let mut read = Vec::new();
    while let Some(operation) = operations.next() {
        read.push(ReadOperation {
            operator: operation.operator(),
            operands: operation
                .operands()
                .iter()
                .map(ToString::to_string)
                .collect(),
            bytes: operation.bytes(),
        });
    }
    (read, operations.stop())
}

/// The operators of `stream`'s operations.
fn operators(stream: &[u8]) -> Vec<Operator> {
    operations_read(stream)
        .0
        .into_iter()
        .map(|read| read.operator)
        .collect()
}

/// Annex A, table A.1's keywords, as the table lists them, `ID` and `EI`
/// left out: they are parts of `BI`'s inline image.
const ANNEX_A: [&str; 71] = [
    "b", "B", "b*", "B*", "BDC", "BI", "BMC", "BT", "BX", "c", "cm", "CS", "cs", "d", "d0", "d1",
    "Do", "DP", "EMC", "ET", "EX", "f", "F", "f*", "G", "g", "gs", "h", "i", "j", "J", "K", "k",
    "l", "m", "M", "MP", "n", "q", "Q", "re", "RG", "rg", "ri", "s", "S", "SC", "sc", "SCN", "scn",
    "sh", "T*", "Tc", "Td", "TD", "Tf", "Tj", "TJ", "TL", "Tm", "Tr", "Ts", "Tw", "Tz", "v", "w",
    "W", "W*", "y", "'", "\"",
];

/// Verifies: REQ-PDF-239. Technique: equivalence partitioning, a class
/// per operator. Oracle: specification (ISO 32000-2 Annex A, table A.1,
/// its keywords written out here).
#[test]
fn every_operator_of_annex_a_is_read_by_its_keyword() {
    let mut operators = Vec::new();
    for keyword in ANNEX_A {
        let operator = Operator::from_keyword(keyword.as_bytes());
        assert_ne!(operator, Operator::Unknown, "{keyword}");
        assert_eq!(operator.keyword(), Some(keyword.as_bytes()), "{keyword}");
        assert_eq!(operator.to_string(), keyword);
        operators.push(operator);
    }
    operators.sort_by_key(|operator| format!("{operator:?}"));
    operators.dedup();
    assert_eq!(
        operators.len(),
        ANNEX_A.len(),
        "each keyword its own operator"
    );
    assert_eq!(Operator::ALL.len(), ANNEX_A.len());
    for keyword in ["ID", "EI", "BIx", "qq", "", "Tj*"] {
        assert_eq!(
            Operator::from_keyword(keyword.as_bytes()),
            Operator::Unknown
        );
    }
    assert_eq!(Operator::Unknown.keyword(), None);
    assert_eq!(
        Operator::Unknown.to_string(),
        "an operator ISO 32000-2 Annex A does not define"
    );
}

/// Verifies: REQ-PDF-239. Technique: equivalence partitioning. Oracle:
/// specification (section 8.5.2: the path construction operators;
/// section 8.6.8: the colour operators).
#[test]
fn the_classes_of_operators_are_those_the_clauses_name() {
    let path: Vec<_> = Operator::ALL
        .iter()
        .filter(|(_, operator)| operator.constructs_path())
        .map(|(keyword, _)| *keyword)
        .collect();
    assert_eq!(path, [&b"c"[..], b"h", b"l", b"m", b"re", b"v", b"y"]);
    let colour: Vec<_> = Operator::ALL
        .iter()
        .filter(|(_, operator)| operator.sets_colour())
        .map(|(keyword, _)| *keyword)
        .collect();
    assert_eq!(
        colour,
        [
            &b"CS"[..],
            b"cs",
            b"G",
            b"g",
            b"K",
            b"k",
            b"RG",
            b"rg",
            b"SC",
            b"sc",
            b"SCN",
            b"scn"
        ]
    );
}

/// Verifies: REQ-PDF-239. Technique: equivalence partitioning, a class
/// per kind of operand. Oracle: specification (section 7.8.2, the
/// operands of section 7.3), the bytes counted by hand.
#[test]
fn an_operation_is_its_operands_and_its_operator_with_their_bytes() {
    let stream = b"1 0 0 1 5.5 -2 cm\n/F1 12 Tf (a\\)b) Tj [(x) -250 <41>] TJ\n\
        /P <</MCID 3>> BDC true false null 7 d0 q % note\nQ";
    let (read, stop) = operations_read(stream);
    assert_eq!(stop, None);
    let shown: Vec<_> = read
        .iter()
        .map(|read| {
            (
                read.operator.to_string(),
                read.operands.join(" "),
                read.bytes.clone(),
            )
        })
        .collect();
    let expected: Vec<(String, String, std::ops::Range<usize>)> = vec![
        ("cm".into(), "1 0 0 1 5.5 -2".into(), 0..17),
        ("Tf".into(), "/F1 12".into(), 18..27),
        ("Tj".into(), "\"a)b\"".into(), 28..37),
        ("TJ".into(), "[\"x\" -250 \"A\"]".into(), 38..56),
        ("BDC".into(), "/P << /MCID 3 >>".into(), 57..75),
        ("d0".into(), "true false null 7".into(), 76..96),
        ("q".into(), String::new(), 97..98),
        ("Q".into(), String::new(), 106..107),
    ];
    assert_eq!(shown, expected);
    let operation = &read[0];
    assert_eq!(operation.operator, Operator::ConcatenateMatrix);
    assert_eq!(&stream[operation.bytes.clone()], b"1 0 0 1 5.5 -2 cm");
}

/// Verifies: REQ-PDF-239. Technique: equivalence partitioning. Oracle:
/// specification (the operands nearest the operator, `Operation::last`
/// and `Operation::numbers`, as `content` defines them).
#[test]
fn an_operator_reads_the_operands_nearest_it() {
    let context = common::context();
    let mut operations = Operations::new(b"/X 1 2 3 m (s) 4 l", &context);
    let operation = operations.next().expect("an operation");
    assert_eq!(operation.numbers::<2>(), Some([2.0, 3.0]));
    assert_eq!(operation.numbers::<3>(), Some([1.0, 2.0, 3.0]));
    assert_eq!(operation.numbers::<4>(), None, "a name is no number");
    assert_eq!(operation.numbers::<5>(), None, "fewer than five");
    assert_eq!(operation.last(0).map(<[Object<'_>]>::len), Some(0));
    assert_eq!(operation.last(4).map(<[Object<'_>]>::len), Some(4));
    assert!(operation.last(5).is_none());
    let operation = operations.next().expect("an operation");
    assert_eq!(operation.numbers::<1>(), Some([4.0]));
    assert_eq!(operation.numbers::<2>(), None, "a string is no number");
    assert!(operations.next().is_none());
}

/// Verifies: REQ-PDF-239. Technique: boundary value analysis at
/// `MOST_OPERANDS`. Oracle: specification (the earliest operands let go,
/// as `content` says).
#[test]
fn operands_past_the_most_any_operator_takes_let_the_earliest_go() {
    let mut stream: String = (0..MOST_OPERANDS + 7)
        .map(|number| number.to_string() + " ")
        .collect();
    stream.push_str("scn");
    let (read, _) = operations_read(stream.as_bytes());
    let operands = &read[0].operands;
    assert_eq!(operands.len(), MOST_OPERANDS);
    assert_eq!(operands[0], "7");
    assert_eq!(operands[MOST_OPERANDS - 1], (MOST_OPERANDS + 6).to_string());
    assert_eq!(
        read[0].bytes.start, 0,
        "the operation's bytes begin with its first operand"
    );

    let exactly: String = (0..MOST_OPERANDS)
        .map(|number| number.to_string() + " ")
        .collect();
    let (read, _) = self::operations_read(format!("{exactly}sc").as_bytes());
    assert_eq!(read[0].operands.len(), MOST_OPERANDS);
    assert_eq!(read[0].operands[0], "0");
}

/// Verifies: REQ-PDF-239. Technique: equivalence partitioning, a class
/// per token that is no operand. Oracle: specification (`content`'s
/// first leniency: such a token is an operator of its own, unknown).
#[test]
fn a_token_that_is_no_operand_is_an_unknown_operator() {
    for (stream, keyword) in [
        (&b"1 ) 2 m"[..], &b")"[..]),
        (b"1 ] 2 m", b"]"),
        (b"1 { 2 m", b"{"),
        (b"1 } 2 m", b"}"),
        (b"1 > 2 m", b">"),
        (b"1 >> 2 m", b">>"),
        (b"1 12abc 2 m", b"12abc"),
        (b"1 +x 2 m", b"+x"),
        (b"1 frob 2 m", b"frob"),
    ] {
        let (read, stop) = operations_read(stream);
        assert_eq!(stop, None);
        assert_eq!(read.len(), 2, "{}", String::from_utf8_lossy(stream));
        assert_eq!(
            stream[read[0].bytes.clone()],
            [&b"1 "[..], keyword].concat()
        );
        assert_eq!(read[0].operator, Operator::Unknown);
        assert_eq!(read[0].operands, ["1"]);
        assert_eq!(read[1].operator, Operator::MoveTo);
        assert_eq!(read[1].operands, ["2"], "the stray token took the 1");
    }
}

/// Verifies: REQ-PDF-239. Technique: equivalence partitioning. Oracle:
/// specification (section 8.9.7: `BI`, the dictionary's abbreviated keys,
/// `ID`, one white space, the data, `EI`).
#[test]
fn an_inline_image_is_one_operation_its_data_up_to_ei() {
    let stream = b"q 1 2 BI /W 2 /H 1 /BPC 8 /CS /G ID \x00\xffEI Q";
    let context = common::context();
    let mut operations = Operations::new(stream, &context);
    assert_eq!(
        operations.next().map(|o| o.operator()),
        Some(Operator::SaveState)
    );
    let image = operations.next().expect("the image");
    assert_eq!(image.operator(), Operator::InlineImage);
    assert_eq!(
        image.bytes(),
        6..stream.len() - 2,
        "from BI to EI, the 1 2 before it no operand"
    );
    let [Object::Stream(data)] = image.operands() else {
        panic!("one stream: {:?}", image.operands());
    };
    assert_eq!(data.raw_data(), b"\x00\xff");
    assert_eq!(data.dictionary().get::<u32>("Width"), Some(2));
    assert_eq!(data.dictionary().get::<u32>("BitsPerComponent"), Some(8));
    assert_eq!(
        operations.next().map(|o| o.operator()),
        Some(Operator::RestoreState)
    );
    assert!(operations.next().is_none());
    assert_eq!(operations.stop(), None);
}

/// Verifies: REQ-PDF-239. Technique: equivalence partitioning, a class
/// per place `EI` occurs. Oracle: specification (`inline`'s rule: the
/// first `EI` that content follows; else the first after white space;
/// else the first).
#[test]
fn an_ei_inside_the_data_is_not_its_end() {
    let data = |stream: &[u8]| -> Vec<u8> {
        let context = common::context();
        let mut operations = Operations::new(stream, &context);
        let image = operations.next().expect("the image");
        let [Object::Stream(data)] = image.operands() else {
            panic!("one stream");
        };
        data.raw_data().to_vec()
    };
    // The data runs up to `EI`, the white space before it included.
    // Followed by data, not content.
    assert_eq!(data(b"BI ID a EI \x80\x81 EI Q"), b"a EI \x80\x81 ");
    // Glued to data on its right: no end.
    assert_eq!(data(b"BI ID aEIb EI Q"), b"aEIb ");
    // Followed by `BI`: content.
    assert_eq!(data(b"BI ID a EI BI ID b EI"), b"a ");
    // Nothing follows content anywhere: the first `EI` after white space.
    assert_eq!(data(b"BI ID aEI x EI )"), b"aEI x ");
    // None after white space: the first.
    assert_eq!(data(b"BI ID aEI )"), b"a");
    // At the stream's end.
    assert_eq!(data(b"BI ID ab EI"), b"ab ");
    // A long word after `EI` is data.
    assert_eq!(data(b"BI ID a EI abcdefgh EI"), b"a EI abcdefgh ");
    // `ID` after `EI` is data.
    assert_eq!(data(b"BI ID a EI ID EI"), b"a EI ID ");
    // Strings, names, arrays, hexadecimal strings and comments are
    // content.
    assert_eq!(
        data(b"BI ID a EI (s(t)\\)) /N [1] <4f> <<>> % c\n true Tj"),
        b"a "
    );
    // A hexadecimal string with a byte no hexadecimal digit is data.
    assert_eq!(data(b"BI ID a EI <4g> EI"), b"a EI <4g> ");
}

/// Verifies: REQ-PDF-239. Technique: boundary value analysis at the
/// window of 256 bytes. Oracle: specification (`inline`: a token the
/// window cuts may be longer than it reads, and is taken as content
/// where it could be).
#[test]
fn the_look_past_ei_ends_at_its_window() {
    let image = |after: &[u8]| -> Vec<u8> {
        let mut stream = b"BI ID a EI ".to_vec();
        stream.extend_from_slice(after);
        let context = common::context();
        let mut operations = Operations::new(&stream, &context);
        let image = operations.next().expect("the image");
        let [Object::Stream(data)] = image.operands() else {
            panic!("one stream");
        };
        data.raw_data().to_vec()
    };
    // 255 bytes of white space and a word cut at the window's end.
    let mut cut = vec![b' '; 254];
    cut.extend_from_slice(b"xyzzyplugh EI");
    assert_eq!(image(&cut), b"a ", "the cut word could be content");
    // The same word within the window is data.
    let mut whole = vec![b' '; 200];
    whole.extend_from_slice(b"xyzzyplugh EI");
    assert_eq!(image(&whole)[..4].to_vec(), b"a EI");
}

/// Verifies: REQ-PDF-239. Technique: equivalence partitioning, a class
/// per cause. Oracle: specification (`content`'s stops: what can be read
/// neither as operand nor as operator ends the reading, said with its
/// offset).
#[test]
fn a_token_that_cannot_be_read_stops_the_reading_where_it_is() {
    let deep = format!("q {} Q", "[".repeat(200));
    for (stream, stop, before) in [
        (deep.as_bytes(), Stop::Unreadable { offset: 2 }, 1),
        (&b"q (unclosed Tj"[..], Stop::Unreadable { offset: 2 }, 1),
        (b"q BI /W 1 ID xx", Stop::ImageUnterminated { offset: 2 }, 1),
        (b"q BI /W 1 xx", Stop::ImageUnterminated { offset: 2 }, 1),
        (b"BI", Stop::ImageUnterminated { offset: 0 }, 0),
    ] {
        let context = common::context();
        let mut operations = Operations::new(stream, &context);
        let mut read = 0;
        while operations.next().is_some() {
            read += 1;
        }
        assert_eq!(read, before, "{}", String::from_utf8_lossy(stream));
        assert_eq!(operations.stop(), Some(stop));
        assert!(
            operations.next().is_none(),
            "a stopped reading stays stopped"
        );
    }
}

/// Verifies: REQ-PDF-239. Technique: equivalence partitioning. Oracle:
/// specification (operands after the last operator are no operation;
/// an empty stream has none).
#[test]
fn operands_without_an_operator_are_no_operation() {
    assert_eq!(operators(b""), Vec::<Operator>::new());
    assert_eq!(operators(b" % only a comment"), Vec::<Operator>::new());
    assert_eq!(operators(b"q 1 2 3"), [Operator::SaveState]);
    assert_eq!(operations_read(b"q 1 2 3").1, None);
}

/// An operand of the properties' operations, and how it is written.
fn operand() -> impl Strategy<Value = String> {
    prop_oneof![
        (-1000_i32..1000).prop_map(|value| value.to_string()),
        atomos_testkit::floats::within(-1000.0_f64..1000.0).prop_map(|value| format!("{value:.3}")),
        "[a-zA-Z][a-zA-Z0-9]{0,6}".prop_map(|name| format!("/{name}")),
        "[a-z ]{0,8}".prop_map(|text| format!("({text})")),
        Just("[1 (a) /b]".to_owned()),
        Just("<</K 1>>".to_owned()),
        Just("true".to_owned()),
    ]
}

/// An operation written as content: its operands and a keyword of
/// Annex A other than `BI`.
fn operation() -> impl Strategy<Value = (Vec<String>, &'static str)> {
    (
        prop::collection::vec(operand(), 0..6),
        prop::sample::select(
            ANNEX_A
                .iter()
                .copied()
                .filter(|keyword| *keyword != "BI")
                .collect::<Vec<_>>(),
        ),
    )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-PDF-239. Technique: property-based testing over any
    /// bytes. Oracle: invariant (a reading ends; operations' bytes rise,
    /// lie apart and within the stream, each ending at its keyword, an
    /// unknown operator's at a token of its own, never at white-space).
    #[test]
    fn any_bytes_are_read_to_an_end(stream in prop::collection::vec(any::<u8>(), 0..512)) {
        let (read, stop) = operations_read(&stream);
        let mut end = 0;
        for operation in &read {
            prop_assert!(operation.bytes.start >= end);
            prop_assert!(operation.bytes.start < operation.bytes.end);
            prop_assert!(operation.bytes.end <= stream.len());
            prop_assert!(operation.operands.len() <= MOST_OPERANDS);
            if operation.operator != Operator::InlineImage {
                if let Some(keyword) = operation.operator.keyword() {
                    prop_assert!(stream[operation.bytes.clone()].ends_with(keyword));
                } else {
                    let last = stream[operation.bytes.end - 1];
                    prop_assert!(!b"\0\t\n\x0c\r ".contains(&last));
                }
            }
            end = operation.bytes.end;
        }
        if let Some(stop) = stop {
            prop_assert!(stop.offset() >= end && stop.offset() < stream.len());
        }
    }

    /// Verifies: REQ-PDF-239. Technique: property-based testing, a round
    /// trip. Oracle: the operations written (each read back with its
    /// operands, from exactly the bytes it was written to).
    #[test]
    fn operations_written_read_back_from_their_bytes(
        operations in prop::collection::vec(operation(), 0..12),
    ) {
        let mut stream = String::new();
        let mut written = Vec::new();
        for (operands, keyword) in &operations {
            let start = stream.len();
            for operand in operands {
                stream.push_str(operand);
                stream.push(' ');
            }
            stream.push_str(keyword);
            written.push(start..stream.len());
            stream.push('\n');
        }
        let (read, stop) = operations_read(stream.as_bytes());
        prop_assert_eq!(stop, None);
        prop_assert_eq!(read.len(), operations.len());
        for ((read, (operands, keyword)), bytes) in read.iter().zip(&operations).zip(&written) {
            prop_assert_eq!(read.operator.keyword(), Some(keyword.as_bytes()));
            prop_assert_eq!(read.operands.len(), operands.len());
            prop_assert_eq!(read.bytes.clone(), bytes.clone());
        }
    }
}
