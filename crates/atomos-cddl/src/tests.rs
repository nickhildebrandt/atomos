// SPDX-License-Identifier: Apache-2.0

//! The reader, the model and the generators, each held to RFC 8610's
//! grammar and to the bounds and names the crate's page states.

use std::fmt::Write as _;

use proptest::prelude::{any, prop_assert, proptest};

use crate::model::{
    Gap, Holding, Kind, MOST_DEPTH, MOST_THROUGH, Options as ModelOptions, Record, Shape,
    Unmodelled, head, model,
};
use crate::naming::{RESERVED_MEMBERS, RESERVED_TYPES, grouped, is_plain, snake, upper_camel};
use crate::protocols::{ALL, Protocol, WEB};
use crate::reader::{Control, Fault, MOST_NESTING, MOST_TEXT, Occurrence, Refused, Type, read};
use crate::{Error, Options, generate};

/// The options every model of the tests is made with.
const MODELLED: ModelOptions<'static> = ModelOptions {
    descriptors: &["descriptor", "socket"],
    confidential: &[],
    public: &[],
    most_message: 65_536,
};

/// A schema with every shape the generators take, each in a record of a
/// message: the golden files' input.
const EVERY_SHAPE: &str = include_str!("../tests/fixtures/schemas/every-shape.cddl");

/// The options the golden files are generated with.
const GOLDEN: Options<'static> = Options {
    schema: "crates/atomos-cddl/tests/fixtures/schemas/every-shape.cddl",
    descriptors: &["sealed-file", "socket"],
    confidential: &["password"],
    public: &["version", "digest"],
    most_message: 65_536,
    roots: &["message"],
};

/// The golden files' options, naming no rule a secret or public: what a
/// schema of the tests' own, which has none of those rules, is generated
/// with.
const PLAIN: Options<'static> = Options {
    confidential: &[],
    public: &[],
    ..GOLDEN
};

/// A protocol of two sides, each side's message a choice of its own: the
/// input of the golden C++ of more than one root.
const TWO_SIDES: &str = include_str!("../tests/fixtures/schemas/two-sides.cddl");

/// The options the two sides' golden C++ is generated with: a root for
/// each side, as the browser's seam protocol has them.
const TWO_SIDED: Options<'static> = Options {
    schema: "crates/atomos-cddl/tests/fixtures/schemas/two-sides.cddl",
    roots: &["command", "event"],
    ..PLAIN
};

/// What `text` is refused for, and the line and column it is refused at.
fn refused(text: &str) -> (Fault, u64, u64) {
    match read(text) {
        Ok(schema) => panic!("{text:?} read as {schema:?}"),
        Err(Refused { at, what }) => (what, at.line(), at.column()),
    }
}

/// What the model of `text` is refused for, and the line it is refused at.
fn gap(text: &str) -> (Gap, u64) {
    let schema = read(text).unwrap_or_else(|refused| panic!("{text:?}: {refused:?}"));
    match model(&schema, &MODELLED) {
        Ok(model) => panic!("{text:?} modelled as {model:?}"),
        Err(Unmodelled { at, what }) => (what, at.line()),
    }
}

/// The model of `text`.
fn modelled(text: &str) -> crate::model::Model {
    let schema = read(text).unwrap_or_else(|refused| panic!("{text:?}: {refused:?}"));
    model(&schema, &MODELLED).unwrap_or_else(|gap| panic!("{text:?}: {gap:?}"))
}

/// The shape of the only field of the record `holder` of `text`'s model.
fn field_shape(text: &str) -> Shape {
    let model = modelled(text);
    let Some(definition) = model.definitions.iter().find(|one| one.name == "holder") else {
        panic!("no holder in {model:?}");
    };
    match &definition.kind {
        Kind::Record(Record { fields, .. }) => fields[0].shape.clone(),
        other => panic!("the holder is {other:?}"),
    }
}

/// A person's text of `least..=most` bytes: what a text whose rule is
/// named neither a secret nor public is.
const fn personal_text(least: u64, most: u64) -> Shape {
    Shape::Text {
        least,
        most,
        holding: Holding::Personal,
    }
}

/// `count` rules `a<n> = a<n + 1>`, the last naming `last`, and a record
/// whose member names the first.
fn chain(count: usize, last: &str) -> String {
    let mut text = "holder = [x: a1]\n".to_owned();
    for at in 1..count {
        let _ = writeln!(text, "a{at} = a{}", at + 1);
    }
    let _ = writeln!(text, "a{count} = {last}");
    text
}

/// Verifies: REQ-WEBPROTOCOL-1. Technique: syntax. Oracle: specification.
/// Every production the reader takes is read as RFC 8610 section 3 and
/// appendix B say: rules, arrays and their members' names and
/// occurrences, choices, enumerations, controls, ranges, parentheses and
/// the comments directly above a rule, a member or a value.
#[test]
fn every_production_the_reader_takes_is_read_as_the_grammar_says() {
    let text = "; The first.\n; Its second line.\nfirst = [0, a: uint .le 7,\n  ; Its b.\n  \
                b: [0*48 tstr .size (1..9)], c: [*3 bool], d: [2* x],\n  e: [+ x], f: [* x], \
                ? g: x]\n\n; Not this one.\n\nsecond = &(\n  ; Red.\n  red: 0, blue: -1)\n\
                third = first / null\nfourth = -5..5 / bstr .size 3\n";
    let schema = read(text).expect("read");
    let names: Vec<&str> = schema.rules.iter().map(|rule| rule.name.as_str()).collect();
    assert_eq!(names, ["first", "second", "third", "fourth"]);
    let first = &schema.rules[0];
    assert_eq!(first.documentation, ["The first.", "Its second line."]);
    assert_eq!((first.at.line(), first.at.column()), (3, 1));
    let Type::Array { members, at } = &first.definition else {
        panic!("first is {:?}", first.definition);
    };
    assert_eq!((at.line(), at.column()), (3, 9));
    assert_eq!(members[0].definition, Type::Integer(0));
    assert_eq!(members[0].name, None);
    let Type::Controlled {
        target,
        control,
        argument,
        at,
    } = &members[1].definition
    else {
        panic!("a is {:?}", members[1].definition);
    };
    assert!(matches!(&**target, Type::Name { name, .. } if name == "uint"));
    assert_eq!(
        (*control, &**argument),
        (Control::AtMost, &Type::Integer(7))
    );
    assert_eq!((at.line(), at.column()), (3, 21));
    assert_eq!(members[2].documentation, ["Its b."]);
    let occurrences: Vec<Occurrence> = members[2..]
        .iter()
        .map(|member| match &member.definition {
            Type::Array { members, .. } => members[0].occurrence,
            _ => member.occurrence,
        })
        .collect();
    let repeated = |least, most| Occurrence::Repeated { least, most };
    assert_eq!(
        occurrences,
        [
            repeated(0, Some(48)),
            repeated(0, Some(3)),
            repeated(2, None),
            repeated(1, None),
            repeated(0, None),
            Occurrence::Optional,
        ]
    );
    let second = &schema.rules[1];
    assert!(
        second.documentation.is_empty(),
        "a blank line ends a comment"
    );
    let Type::Enumeration { values, .. } = &second.definition else {
        panic!("second is {:?}", second.definition);
    };
    let read_values: Vec<(&str, i128, &[String])> = values
        .iter()
        .map(|value| {
            (
                value.name.as_str(),
                value.value,
                value.documentation.as_slice(),
            )
        })
        .collect();
    assert_eq!(
        read_values,
        [("red", 0, &["Red.".to_owned()][..]), ("blue", -1, &[][..])]
    );
    let Type::Choice(alternatives) = &schema.rules[2].definition else {
        panic!("third is {:?}", schema.rules[2].definition);
    };
    assert_eq!(alternatives.len(), 2);
    let Type::Choice(alternatives) = &schema.rules[3].definition else {
        panic!("fourth is {:?}", schema.rules[3].definition);
    };
    assert_eq!(alternatives[0], Type::Range { low: -5, high: 5 });
    assert!(matches!(
        &alternatives[1],
        Type::Controlled { control: Control::Size, argument, .. } if **argument == Type::Integer(3)
    ));
}

/// Verifies: REQ-WEBPROTOCOL-1. Technique: syntax, partition. Oracle: specification.
/// Every text the reader does not take is refused with the fault of its
/// kind, at the line and column of what is wrong: each production mutated
/// once, and each construct of CDDL the reader leaves out, by name.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one table of every text refused, each row a production mutated or a construct left out"
)]
fn every_text_the_reader_does_not_take_is_refused_where_it_is_wrong() {
    let unexpected = |wanted: &'static str, found: &str| Fault::Unexpected {
        wanted,
        found: found.to_owned(),
    };
    let cases: Vec<(&str, Fault, u64, u64)> = vec![
        ("", unexpected("a rule", "the end of the schema"), 1, 1),
        ("a = %", Fault::Character('%'), 1, 5),
        ("; caf\u{e9}\na = bool", Fault::Commented('\u{e9}'), 1, 6),
        ("; a\\\na = bool", Fault::Commented('\\'), 1, 4),
        ("; a\rb\na = bool", Fault::Commented('\r'), 1, 4),
        ("; a\u{7}\na = bool", Fault::Commented('\u{7}'), 1, 4),
        ("a = \"open", Fault::OpenText, 1, 5),
        ("a = \"open\nb = bool", Fault::OpenText, 1, 5),
        ("a = \"a\\\"b\"", Fault::Escape, 1, 7),
        ("a = 0x10", Fault::Number("0x10".to_owned()), 1, 5),
        ("a = 1.5", Fault::Number("1.5".to_owned()), 1, 5),
        ("a = [1e3]", Fault::Number("1e3".to_owned()), 1, 6),
        (
            "a = 18446744073709551616",
            Fault::Number("18446744073709551616".to_owned()),
            1,
            5,
        ),
        (
            "a = -9223372036854775809",
            Fault::Number("-9223372036854775809".to_owned()),
            1,
            5,
        ),
        ("= bool", unexpected("a rule's name", "\"=\""), 1, 1),
        (
            "\"a\" = bool",
            unexpected("a rule's name", "the text \"a\""),
            1,
            1,
        ),
        ("a bool", unexpected("`=`", "the name bool"), 1, 3),
        ("a =", unexpected("a type", "the end of the schema"), 1, 4),
        ("a = ]", unexpected("a type", "\"]\""), 1, 5),
        ("a = [b c]", unexpected("`,` or `]`", "the name c"), 1, 8),
        ("a = [x: (bool]", unexpected("`)`", "\"]\""), 1, 14),
        ("a = &(x 1)", unexpected("`:`", "the integer 1"), 1, 9),
        ("a = &(x: y)", unexpected("an integer", "the name y"), 1, 10),
        (
            "a = &(x:",
            unexpected("an integer", "the end of the schema"),
            1,
            9,
        ),
        (
            "a = &(1: 2)",
            unexpected("a value's name", "the integer 1"),
            1,
            7,
        ),
        (
            "a = &(x: 1 y: 2)",
            unexpected("`,` or `)`", "the name y"),
            1,
            12,
        ),
        (
            "a = [b: \"x\"]",
            Fault::Unsupported("a text literal as a type"),
            1,
            9,
        ),
        ("a = .size", unexpected("a type", "the control .size"), 1, 5),
        ("a<t> = t", Fault::Unsupported("a generic rule"), 1, 2),
        (
            "a /= b",
            Fault::Unsupported("a choice added to a rule"),
            1,
            3,
        ),
        (
            "a //= b",
            Fault::Unsupported("a choice added to a rule"),
            1,
            3,
        ),
        (
            "a = (b: bool)",
            Fault::Unsupported("a group rule or a map"),
            1,
            5,
        ),
        (
            "a = {b: bool}",
            Fault::Unsupported("a group rule or a map"),
            1,
            5,
        ),
        ("a = [{b: bool}]", Fault::Unsupported("a map"), 1, 6),
        ("a = b<c>", Fault::Unsupported("a generic argument"), 1, 6),
        ("a = b // c", Fault::Unsupported("a group choice"), 1, 7),
        (
            "a = 1...3",
            Fault::Unsupported("a range that excludes its end"),
            1,
            6,
        ),
        (
            "a = 1..b",
            Fault::Unsupported("a range of other than integers"),
            1,
            6,
        ),
        (
            "a = tstr .regexp b",
            Fault::Unsupported("a control other than .size and .le"),
            1,
            10,
        ),
        (
            "a = ~b",
            Fault::Unsupported("an unwrap, a cut or a major type"),
            1,
            5,
        ),
        (
            "a = [^ b]",
            Fault::Unsupported("an unwrap, a cut or a major type"),
            1,
            6,
        ),
        (
            "a = #6",
            Fault::Unsupported("an unwrap, a cut or a major type"),
            1,
            5,
        ),
        (
            "a = [b => bool]",
            Fault::Unsupported("a key of a map"),
            1,
            6,
        ),
        (
            "a = &b",
            Fault::Unsupported("a choice made of a group's rule"),
            1,
            5,
        ),
        ("a = 3..1", Fault::EmptyRange { low: 3, high: 1 }, 1, 6),
        (
            "a = [3*1 bool]",
            Fault::EmptyRange { low: 3, high: 1 },
            1,
            6,
        ),
        ("a = [-1*2 bool]", Fault::Number("-1".to_owned()), 1, 6),
        ("a = [1*-2 bool]", Fault::Number("-2".to_owned()), 1, 8),
        ("a = bool\nb = %", Fault::Character('%'), 2, 5),
    ];
    for (text, fault, line, column) in cases {
        assert_eq!(refused(text), (fault, line, column), "{text:?}");
    }
}

/// Verifies: REQ-WEBPROTOCOL-1. Technique: boundary. Oracle: specification.
/// A schema of [`MOST_TEXT`] bytes is read and one of a byte more refused
/// at that byte; types nested [`MOST_NESTING`] deep are read and one level
/// more refused.
#[test]
fn the_text_s_length_and_its_nesting_are_bounded() {
    let filler = |length: usize| {
        let mut text = "a = bool\n".to_owned();
        text.push_str(&" ".repeat(length - text.len()));
        text
    };
    assert!(read(&filler(MOST_TEXT)).is_ok());
    let past = refused(&filler(MOST_TEXT + 1));
    assert_eq!((past.0, past.1), (Fault::TooLong, 2));
    let nested = |levels: usize| {
        // The rule's type is one level and the member's another.
        format!(
            "a = [x: {}bool{}]",
            "(".repeat(levels - 2),
            ")".repeat(levels - 2)
        )
    };
    assert!(read(&nested(MOST_NESTING)).is_ok());
    assert_eq!(refused(&nested(MOST_NESTING + 1)).0, Fault::TooDeep);
}

/// Verifies: REQ-WEBPROTOCOL-1. Technique: partition. Oracle: specification.
/// A carriage return that ends a comment's line is a line's end, and the
/// comment's documentation is the line without it; each fault is said in
/// words.
#[test]
fn a_line_ended_by_a_carriage_return_is_read_as_any_line() {
    let schema = read("; A rule.\r\na = bool\r\n").expect("read");
    assert_eq!(schema.rules[0].documentation, ["A rule."]);
    for (fault, said) in [
        (Fault::TooLong, "a schema longer than 1048576 bytes"),
        (
            Fault::Character('%'),
            "the character '%', which begins no token of CDDL",
        ),
        (
            Fault::Commented('\\'),
            "the character '\\\\' in a comment, which holds printable ASCII without a backslash",
        ),
        (Fault::OpenText, "a text literal not closed on its line"),
        (
            Fault::Escape,
            "an escape in a text literal, which this reader does not take",
        ),
        (
            Fault::Number("1.5".to_owned()),
            "the number 1.5, which is no integer of 64 bits in decimal",
        ),
        (
            Fault::Unexpected {
                wanted: "a type",
                found: "\"]\"".to_owned(),
            },
            "\"]\", where a type belongs",
        ),
        (
            Fault::Unsupported("a map"),
            "a map, which this reader does not take (see atomos-cddl's page)",
        ),
        (Fault::TooDeep, "types nested deeper than 32"),
        (
            Fault::EmptyRange { low: 3, high: 1 },
            "a range from 3 down to 1",
        ),
    ] {
        assert_eq!(fault.to_string(), said);
    }
    let (what, ..) = refused("a = %");
    let refusal = read("a = %").expect_err("refused");
    assert_eq!(refusal.to_string(), format!("{what} at line 1, column 5"));
}

/// Verifies: REQ-WEBPROTOCOL-1, REQ-WEBPROTOCOL-2. Technique: partition. Oracle: specification.
/// Each kind of definition is modelled as the crate's page says: a record
/// with its kind and fields, a choice of records, an enumeration, and an
/// alias resolved where it is named; each message's most bytes and depth
/// are what RFC 8949's heads and the bounds make of it.
#[test]
fn each_kind_of_definition_is_modelled_and_measured() {
    let model = modelled(
        "message = ping / pong\n; A ping.\nping = [0, id: id, tag: tstr .size (0..30)]\n\
         id = 0..1000\npong = [1, ids: [0*3 id], colour: colour / null]\n\
         colour = &(red: 0, blue: 24)\n",
    );
    let summary: Vec<(&str, u64, u8)> = model
        .definitions
        .iter()
        .map(|definition| (definition.name.as_str(), definition.most, definition.depth))
        .collect();
    // ping: the array's head, its kind, id's head of 1000 (three bytes)
    // and the text's head of 30 (two bytes) and 30 bytes. pong: the
    // array's head, its kind, the list's head and three of id's, and the
    // colour's head of 24 (two bytes).
    let asking = head(3) + head(0) + head(1000) + head(30) + 30;
    let answering = head(3) + head(1) + head(3) + 3 * head(1000) + head(24);
    assert_eq!(
        summary,
        [
            ("message", asking.max(answering), 2),
            ("ping", asking, 1),
            ("pong", answering, 2),
            ("colour", head(24), 0),
        ]
    );
    assert_eq!(model.definitions[1].documentation, ["A ping."]);
    assert_eq!(
        model.definitions[0].kind,
        Kind::Choice(vec!["ping".to_owned(), "pong".to_owned()])
    );
    let Kind::Record(pong_record) = &model.definitions[2].kind else {
        panic!("pong is {:?}", model.definitions[2].kind);
    };
    assert_eq!(pong_record.kind, Some(1));
    assert_eq!(
        pong_record.fields[0].shape,
        Shape::List {
            item: Box::new(Shape::Integer { low: 0, high: 1000 }),
            least: 0,
            most: 3,
        }
    );
    assert_eq!(
        pong_record.fields[1].shape,
        Shape::Optional(Box::new(Shape::Named("colour".to_owned())))
    );
    let Kind::Enumeration(values) = &model.definitions[3].kind else {
        panic!("colour is {:?}", model.definitions[3].kind);
    };
    let numbers: Vec<(&str, u64)> = values
        .iter()
        .map(|value| (value.name.as_str(), value.number))
        .collect();
    assert_eq!(numbers, [("red", 0), ("blue", 24)]);
}

/// Verifies: REQ-WEBPROTOCOL-2. Technique: partition. Oracle: specification.
/// Each scalar a member may be is the shape its bounds say, the
/// rule of each kind of descriptor a descriptor of that kind, and a negative integer's head counted
/// by its argument, `-1 - n`.
#[test]
fn each_scalar_is_the_shape_its_bounds_say() {
    let cases: Vec<(&str, Shape)> = vec![
        ("bool", Shape::Bool),
        ("uint .le 9", Shape::Integer { low: 0, high: 9 }),
        ("-3..3", Shape::Integer { low: -3, high: 3 }),
        ("7", Shape::Integer { low: 7, high: 7 }),
        ("tstr .size (1..2)", personal_text(1, 2)),
        ("text .size 4", personal_text(4, 4)),
        (
            "bstr .size (0..9)",
            Shape::Bytes {
                least: 0,
                most: 9,
                holding: Holding::Personal,
            },
        ),
        (
            "bytes .size 2",
            Shape::Bytes {
                least: 2,
                most: 2,
                holding: Holding::Personal,
            },
        ),
        ("descriptor", Shape::Descriptor("descriptor".to_owned())),
        ("socket", Shape::Descriptor("socket".to_owned())),
        ("(bool)", Shape::Bool),
        ("nil / bool", Shape::Optional(Box::new(Shape::Bool))),
    ];
    for (written, shape) in cases {
        let text =
            format!("holder = [x: {written}]\ndescriptor = uint .le 252\nsocket = uint .le 252\n");
        assert_eq!(field_shape(&text), shape, "{written}");
    }
    let model = modelled("holder = [x: -300..-1]");
    assert_eq!(model.definitions[0].most, head(1) + head(299));
    let model = modelled("holder = [x: -1..0]");
    assert_eq!(model.definitions[0].most, head(1) + 1);
}

/// Verifies: REQ-WEBPROTOCOL-2, REQ-WEBPROTOCOL-3. Technique: partition. Oracle: specification.
/// Every schema the model cannot make code of is refused with the gap of
/// its kind, at the line of what makes it: an unbounded length, a name
/// twice, undefined or reserved, a recursion, an integer out of 64 bits,
/// and every construct the model takes nowhere.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one table of every schema refused, each row a gap of the model"
)]
fn every_schema_the_model_cannot_make_code_of_is_refused_where_it_is_wrong() {
    let shape = Gap::Shape;
    let name = |name: &str| Gap::Name(name.to_owned());
    let cases: Vec<(&str, Gap, u64)> = vec![
        (
            "a = [x: bool]\na = [y: bool]",
            Gap::Twice("a".to_owned()),
            2,
        ),
        ("holder = [x: y]", Gap::Undefined("y".to_owned()), 1),
        (
            "holder = [x: y]\ny = z\nz = y",
            Gap::Recursive("y".to_owned()),
            3,
        ),
        (
            "holder = [x: holder]",
            Gap::Recursive("holder".to_owned()),
            1,
        ),
        ("holder = [x: tstr]", Gap::UnboundedString, 1),
        ("holder = [x: bytes]", Gap::UnboundedString, 1),
        ("holder = [x: uint]", Gap::UnboundedInteger, 1),
        ("holder = [x: int]", Gap::UnboundedInteger, 1),
        ("holder = [x: [* bool]]", Gap::UnboundedList, 1),
        ("holder = [+ x: bool]", Gap::UnboundedList, 1),
        ("holder = [x: 0..9223372036854775808]", Gap::OutOfRange, 1),
        (
            "holder = [x: uint .le 9223372036854775808]",
            Gap::OutOfRange,
            1,
        ),
        ("holder = [x: tstr .size (-1..3)]", Gap::OutOfRange, 1),
        ("a = &(x: -1)", Gap::OutOfRange, 1),
        ("a = &(x: 9223372036854775808)", Gap::OutOfRange, 1),
        ("holder = [0, bool]", Gap::Unnamed, 1),
        (
            "holder = [x: bool, x: bool]",
            Gap::Repeated("x".to_owned()),
            1,
        ),
        ("a = &(x: 0, x: 1)", Gap::Repeated("x".to_owned()), 1),
        ("a = &(x: 0, y: 0)", Gap::Repeated("0".to_owned()), 1),
        ("m = a / 5\na = [0]", Gap::Choice, 1),
        ("m = a / b\na = [0]\nb = bool", Gap::Choice, 1),
        ("m = a / b\na = [0]\nb = [x: bool]", Gap::Choice, 1),
        ("m = null / nil", Gap::Undefined("null".to_owned()), 1),
        ("m = a / b\na = [0]\nb = [0]", Gap::Kind(0), 3),
        ("holder = [-1, x: bool]", Gap::Kind(-1), 1),
        (
            "holder = [x: tstr .size bool]",
            shape("a control whose argument is no integer or range"),
            1,
        ),
        (
            "holder = [x: (0..3) .le 5]",
            shape(".le on other than uint"),
            1,
        ),
        (
            "holder = [x: int .le 5]",
            shape(".le on other than uint, or with a range"),
            1,
        ),
        (
            "holder = [x: uint .le (1..5)]",
            shape(".le on other than uint, or with a range"),
            1,
        ),
        (
            "holder = [x: uint .size 5]",
            shape(".size on other than a string"),
            1,
        ),
        ("holder = [x: tstr .le 5]", shape(".le on a string"), 1),
        (
            "holder = [x: [0*2 [0*2 bool]]]",
            shape("a list of lists or of optionals"),
            1,
        ),
        (
            "holder = [x: [0*2 (bool / null)]]",
            shape("a list of lists or of optionals"),
            1,
        ),
        (
            "holder = [x: (bool / null) / null]",
            shape("an optional of an optional"),
            1,
        ),
        (
            "holder = [x: [bool, bool]]",
            shape("an array type that is no list of one member"),
            1,
        ),
        (
            "holder = [x: [bool]]",
            shape("an array type that is no list of one member"),
            1,
        ),
        (
            "holder = [? x: bool]",
            shape("an optional member of an array: write `name: type / null`"),
            1,
        ),
        (
            "holder = [2*3 x: bool]",
            shape("a repeated member of a record: write `name: [least*most type]`"),
            1,
        ),
        (
            "holder = [x: bool / 0..3]",
            shape("a choice or an enumeration inside a member: give it a rule"),
            1,
        ),
        (
            "holder = [x: &(a: 0)]",
            shape("a choice or an enumeration inside a member: give it a rule"),
            1,
        ),
        (
            "holder = [x: null]",
            shape("null alone, which carries nothing"),
            1,
        ),
        ("Holder = [x: bool]", name("Holder"), 1),
        ("holder_one = [x: bool]", name("holder_one"), 1),
        ("holder = [x-1: bool]", name("x-1"), 1),
        ("holder = [x_y: bool]", name("x_y"), 1),
        ("item = [x: bool]", name("item"), 1),
        ("holder = [type: bool]", name("type"), 1),
        ("holder = [reading: bool]", name("reading"), 1),
        ("holder = [e: bool]", name("e"), 1),
        (
            "message = load-error / other\nload-error = [0]\nother = [1]",
            name("load-error"),
            2,
        ),
        ("a = &(self: 0)", name("self"), 1),
    ];
    for (text, expected, line) in cases {
        assert_eq!(gap(text), (expected, line), "{text:?}");
    }
}

/// Verifies: REQ-WEBPROTOCOL-2. Technique: boundary. Oracle: specification.
/// A message of exactly the bound on a message is modelled and one of a
/// byte more refused, as is one that may name a descriptor more than one
/// message carries; a message nested [`MOST_DEPTH`] arrays deep is
/// modelled and one level more refused; a name resolved through
/// [`MOST_THROUGH`] aliases is modelled and one more refused, as is a
/// record nested that deep.
#[test]
fn a_message_s_length_depth_and_chain_of_names_are_bounded() {
    // [0, x: bstr .size n]: the array's head, the kind, the string's head
    // of three bytes (n is at most 65,535) and the bytes. A message is a
    // choice of records; a rule of one name is an alias.
    let sized = |most: u64| {
        format!("message = holder / other\nholder = [0, x: bstr .size (0..{most})]\nother = [1]")
    };
    let fitting = 65_536 - 1 - 1 - 3;
    assert!(model(&read(&sized(fitting)).expect("read"), &MODELLED).is_ok());
    assert_eq!(
        gap(&sized(fitting + 1)),
        (
            Gap::TooLong {
                name: "holder".to_owned(),
                most: 65_537,
                bound: 65_536,
            },
            2
        )
    );
    // Descriptors: one list at the most one message carries, and one more
    // beside it.
    let carrying = |extra: &str| {
        format!(
            "message = holder / other\nholder = [0, x: [0*253 descriptor]{extra}]\n\
             other = [1]\ndescriptor = uint .le 252"
        )
    };
    assert!(model(&read(&carrying("")).expect("read"), &MODELLED).is_ok());
    assert_eq!(
        gap(&carrying(", y: descriptor")),
        (
            Gap::TooManyDescriptors {
                name: "holder".to_owned(),
                most: 254,
            },
            2
        )
    );
    let deep = |levels: u8| {
        let mut text = "message = r1 / other\nother = [1]\nr1 = [0, x: r2]\n".to_owned();
        for level in 2..levels {
            let _ = writeln!(text, "r{level} = [x: r{}]", level + 1);
        }
        let _ = writeln!(text, "r{levels} = [x: bool]");
        text
    };
    assert!(model(&read(&deep(MOST_DEPTH)).expect("read"), &MODELLED).is_ok());
    assert_eq!(
        gap(&deep(MOST_DEPTH + 1)),
        (
            Gap::TooDeep {
                name: "r1".to_owned(),
                depth: MOST_DEPTH + 1,
            },
            3
        )
    );
    assert_eq!(
        field_shape(&chain(MOST_THROUGH, "bool")),
        Shape::Bool,
        "{MOST_THROUGH} aliases"
    );
    let past = MOST_THROUGH + 1;
    assert_eq!(
        gap(&chain(past, "bool")),
        (
            Gap::Chain(format!("a{past}")),
            u64::try_from(past).expect("small")
        )
    );
    let nested = |count: usize| {
        let mut text = String::new();
        for at in 1..count {
            let _ = writeln!(text, "r{at} = [x: r{}]", at + 1);
        }
        let _ = writeln!(text, "r{count} = [x: bool]");
        text
    };
    assert!(model(&read(&nested(MOST_THROUGH)).expect("read"), &MODELLED).is_ok());
    assert_eq!(
        gap(&nested(MOST_THROUGH + 1)),
        (
            Gap::Chain(format!("r{}", MOST_THROUGH + 1)),
            u64::try_from(MOST_THROUGH + 1).expect("small")
        )
    );
}

/// Verifies: REQ-WEBPROTOCOL-2, REQ-WEBPROTOCOL-3. Technique: partition. Oracle: specification.
/// Each gap is said in words, its place after it.
#[test]
fn each_gap_is_said_in_words() {
    for (what, said) in [
        (Gap::Twice("a".to_owned()), "a second rule named a"),
        (Gap::Undefined("a".to_owned()), "a, which no rule defines"),
        (
            Gap::Recursive("a".to_owned()),
            "a, which is defined through itself",
        ),
        (Gap::UnboundedString, "a string without .size"),
        (Gap::UnboundedInteger, "an integer without a range"),
        (
            Gap::UnboundedList,
            "a list without an upper bound on its count",
        ),
        (Gap::OutOfRange, "an integer outside -2^63..2^63-1"),
        (Gap::Unnamed, "a member without a name"),
        (Gap::Repeated("a".to_owned()), "a twice"),
        (
            Gap::Choice,
            "a choice of other than records each of a kind of its own, or of a type and null",
        ),
        (
            Gap::Kind(-1),
            "the kind -1, which is negative or given twice",
        ),
        (Gap::Shape("a map"), "a map"),
        (
            Gap::Name("A".to_owned()),
            "the name A, which is no plain kebab-case or is reserved in the generated code",
        ),
        (
            Gap::TooDeep {
                name: "a".to_owned(),
                depth: 17,
            },
            "a nests 17 arrays deep, more than the 16 Chromium's CBOR takes",
        ),
        (
            Gap::Chain("a".to_owned()),
            "a, resolved through more than 64 names",
        ),
        (
            Gap::TooManyDescriptors {
                name: "a".to_owned(),
                most: 254,
            },
            "a may name 254 descriptors, more than the 253 one message carries",
        ),
        (
            Gap::TooLong {
                name: "a".to_owned(),
                most: 9,
                bound: 8,
            },
            "a may take 9 bytes encoded, more than the 8 a message may",
        ),
    ] {
        assert_eq!(what.to_string(), said);
    }
    let unmodelled = model(&read("holder = [x: y]").expect("read"), &MODELLED).expect_err("a gap");
    assert_eq!(
        unmodelled.to_string(),
        "y, which no rule defines at line 1, column 14"
    );
}

/// Verifies: REQ-WEBPROTOCOL-2. Technique: boundary. Oracle: specification.
/// RFC 8949's heads: one byte below 24, then one, two, four and eight more,
/// at each boundary and the value beyond it.
#[test]
fn a_head_takes_the_bytes_rfc_8949_gives_its_argument() {
    let cases = [
        (0, 1),
        (23, 1),
        (24, 2),
        (0xff, 2),
        (0x100, 3),
        (0xffff, 3),
        (0x1_0000, 5),
        (0xffff_ffff, 5),
        (0x1_0000_0000, 9),
        (u64::MAX, 9),
    ];
    for (argument, bytes) in cases {
        assert_eq!(head(argument), bytes, "{argument}");
    }
}

/// Verifies: REQ-WEBPROTOCOL-3. Technique: partition, boundary. Oracle: specification.
/// Names are said in each case the code writes them in, numbers grouped
/// by threes from five digits on, and only plain `kebab-case` is taken.
#[test]
fn names_and_numbers_are_said_as_each_language_writes_them() {
    assert_eq!(upper_camel("open-profile"), "OpenProfile");
    assert_eq!(upper_camel("a.b_c--d"), "ABCD");
    assert_eq!(snake("bypass-cache"), "bypass_cache");
    assert_eq!(snake("a.B-c"), "a_b_c");
    for (number, written) in [
        (0, "0"),
        (9999, "9999"),
        (10_000, "10_000"),
        (-10_000, "-10_000"),
        (65_536, "65_536"),
        (1_000_000, "1_000_000"),
    ] {
        assert_eq!(grouped(number, '_'), written);
    }
    assert_eq!(grouped(4_294_967_295, '\''), "4'294'967'295");
    for plain in ["a", "tab", "open-profile", "x1", "a-b2-c"] {
        assert!(is_plain(plain), "{plain}");
    }
    for unplain in [
        "",
        "A",
        "a_b",
        "a.b",
        "a--b",
        "-a",
        "a-",
        "a-1",
        "1a",
        "caf\u{e9}",
    ] {
        assert!(!is_plain(unplain), "{unplain}");
    }
}

/// Verifies: REQ-WEBPROTOCOL-15. Technique: decision-table. Oracle: specification.
/// A member named as a secret by the words of its name and holding its
/// value as plain text or bytes is the generator's to refuse: a secret's
/// word where it holds text or bytes, alone, in a list or as an optional;
/// key material's where it holds bytes; never where its rule is a secret,
/// a word clears it or names nothing secret.
#[test]
fn a_member_named_as_a_secret_is_refused_where_it_is_held_plain() {
    let schema = read(
        "holder = [password: tstr .size (0..4), api-tokens: [0*2 bstr .size (0..4)],\n\
         maybe-secret: tstr .size (0..4) / null, key: bstr .size (0..4),\n\
         key-text: tstr .size (0..4), secret-count: 0..4, public-key: bstr .size (0..4),\n\
         credentials: bstr .size (0..4), user: tstr .size (0..4), token: hidden,\n\
         tokens: [0*2 hidden] / null]\n\
         hidden = tstr .size (1..4)",
    )
    .expect("read");
    let options = ModelOptions {
        confidential: &["hidden"],
        ..MODELLED
    };
    let model = model(&schema, &options).expect("modelled");
    let Kind::Record(record) = &model.definitions[0].kind else {
        panic!("a record");
    };
    let plain: Vec<(&str, bool)> = record
        .fields
        .iter()
        .map(|field| (field.name.as_str(), crate::rust::unsecret(field)))
        .collect();
    assert_eq!(
        plain,
        [
            ("password", true),
            ("api-tokens", true),
            ("maybe-secret", true),
            ("key", true),
            ("key-text", false),
            ("secret-count", false),
            ("public-key", false),
            ("credentials", false),
            ("user", false),
            ("token", false),
            ("tokens", false),
        ]
    );
}

/// Verifies: REQ-WEBPROTOCOL-15, REQ-WEBPROTOCOL-16. Technique: partition. Oracle: specification.
/// A member whose rule the options name a secret is a secret text, alone,
/// as an optional, in a list and through any alias of the rule; one whose
/// rule they name public is public text or bytes; every other text or
/// byte string is a person's. A rule named a secret that is no text
/// string, and one named public that is no text or byte string or names
/// a secret, is refused at its rule.
#[test]
fn a_rule_named_a_secret_or_public_makes_every_member_of_it_so() {
    let options = ModelOptions {
        confidential: &["pin", "also-pin"],
        public: &["version", "digest"],
        ..MODELLED
    };
    let shapes = |text: &str| {
        let schema = read(text).unwrap_or_else(|refused| panic!("{text:?}: {refused:?}"));
        let model = model(&schema, &options).unwrap_or_else(|gap| panic!("{text:?}: {gap:?}"));
        match &model.definitions[0].kind {
            Kind::Record(Record { fields, .. }) => fields
                .iter()
                .map(|field| field.shape.clone())
                .collect::<Vec<_>>(),
            other => panic!("{other:?}"),
        }
    };
    let secret = Shape::Secret { least: 4, most: 63 };
    assert_eq!(
        shapes(
            "holder = [alone: pin, maybe: pin / null, many: [0*2 pin], aliased: alias,\n\
             again: also-pin, version: version, digest: digest, text: tstr .size (0..2),\n\
             bytes: bstr .size 3]\n\
             pin = tstr .size (4..63)\nalias = pin\nalso-pin = alias\n\
             version = tstr .size (1..9)\ndigest = bstr .size 2"
        ),
        [
            secret.clone(),
            Shape::Optional(Box::new(secret.clone())),
            Shape::List {
                item: Box::new(secret.clone()),
                least: 0,
                most: 2,
            },
            secret.clone(),
            secret,
            Shape::Text {
                least: 1,
                most: 9,
                holding: Holding::Public,
            },
            Shape::Bytes {
                least: 2,
                most: 2,
                holding: Holding::Public,
            },
            personal_text(0, 2),
            Shape::Bytes {
                least: 3,
                most: 3,
                holding: Holding::Personal,
            },
        ]
    );
    for (text, gap, line) in [
        (
            "holder = [x: 0..1]\npin = bstr .size 4",
            Gap::Confidential("pin".to_owned()),
            2,
        ),
        (
            "holder = [x: pin]\npin = 0..9",
            Gap::Confidential("pin".to_owned()),
            2,
        ),
        (
            "pin = tstr .size (4..63) / null",
            Gap::Confidential("pin".to_owned()),
            1,
        ),
        (
            "holder = [x: version]\nversion = 0..9",
            Gap::Public("version".to_owned()),
            2,
        ),
        (
            "holder = [x: 0..1]\npin = tstr .size (4..63)\nversion = pin",
            Gap::Public("version".to_owned()),
            3,
        ),
    ] {
        let schema = read(text).unwrap_or_else(|refused| panic!("{text:?}: {refused:?}"));
        match model(&schema, &options) {
            Ok(model) => panic!("{text:?} modelled as {model:?}"),
            Err(Unmodelled { at, what }) => assert_eq!((what, at.line()), (gap, line), "{text}"),
        }
    }
    assert_eq!(
        Gap::Confidential("pin".to_owned()).to_string(),
        "pin, named as a secret, is no text string"
    );
    assert_eq!(
        Gap::Public("version".to_owned()).to_string(),
        "version, named as public, is no text or byte string, or is a secret"
    );
}

/// Verifies: REQ-WEBPROTOCOL-3. Technique: partition. Oracle: invariant.
/// The reserved names are sorted and each once, and every name the
/// generated C++ defines at the namespace's scope -- a struct, a function
/// -- is reserved or a definition's own: no definition can shadow one.
#[test]
fn every_name_the_generated_code_defines_is_reserved() {
    for list in [RESERVED_TYPES, RESERVED_MEMBERS] {
        assert!(list.windows(2).all(|pair| pair[0] < pair[1]), "{list:?}");
    }
    let output = generate(EVERY_SHAPE, &GOLDEN).expect("generated");
    let model = modelled(EVERY_SHAPE);
    let own: Vec<String> = model
        .definitions
        .iter()
        .map(|definition| upper_camel(&definition.name))
        .collect();
    for (file, code) in &output.cpp {
        for line in code.lines() {
            let defined = line
                .strip_prefix("struct ")
                .or_else(|| line.strip_prefix("enum class "))
                .and_then(|rest| rest.split([' ', ';']).next())
                .or_else(|| {
                    let before = line.split('(').next()?;
                    (line.contains('(') && !line.starts_with([' ', '/', '#', '}']))
                        .then(|| before.rsplit([' ', '*', '&']).next())
                        .flatten()
                });
            let Some(defined) = defined else {
                continue;
            };
            if defined.is_empty()
                || defined
                    .chars()
                    .all(|character| character.is_ascii_uppercase() || character == '_')
            {
                continue;
            }
            assert!(
                RESERVED_TYPES.contains(&defined) || own.iter().any(|name| name == defined),
                "{file} defines {defined}, which no definition may be named and none is: {line}"
            );
        }
    }
}

/// Verifies: REQ-WEBPROTOCOL-1, REQ-WEBPROTOCOL-2. Technique: partition. Oracle: specification.
/// [`generate`] refuses a text that is no schema, rules that describe no
/// protocol, and a root that is no choice of them; the protocols the
/// workspace generates each name their files from the workspace's root.
#[test]
fn generating_refuses_what_describes_no_protocol_and_names_every_file() {
    assert!(matches!(generate("a = %", &GOLDEN), Err(Error::Refused(_))));
    assert!(matches!(
        generate("holder = [x: y]", &GOLDEN),
        Err(Error::Unmodelled(_))
    ));
    let with_root = |root: &'static [&'static str]| Options {
        roots: root,
        ..GOLDEN
    };
    assert_eq!(
        generate(EVERY_SHAPE, &with_root(&["nothing"])),
        Err(Error::Root("nothing".to_owned()))
    );
    assert_eq!(
        generate(EVERY_SHAPE, &with_root(&["ping"])),
        Err(Error::Root("ping".to_owned()))
    );
    for (error, said) in [
        (
            generate("a = %", &GOLDEN).expect_err("refused"),
            "the schema is not read",
        ),
        (
            generate("holder = [x: y]", &GOLDEN).expect_err("refused"),
            "the schema's rules describe no protocol",
        ),
        (
            Error::Root("ping".to_owned()),
            "ping, named as a message, is no choice of the schema",
        ),
    ] {
        assert_eq!(error.to_string(), said);
    }
    let protocol = Protocol {
        name: "every-shape",
        rust: "crates/a/src/generated",
        options: GOLDEN,
    };
    let paths: Vec<String> = protocol
        .files(EVERY_SHAPE)
        .expect("generated")
        .into_iter()
        .map(|(path, _)| path)
        .collect();
    assert_eq!(
        paths,
        [
            "crates/a/src/generated/mod.rs",
            "crates/a/src/generated/codec/mod.rs",
            "crates/a/src/generated/codec/message.rs",
            "crates/a/src/generated/codec/others.rs",
            "crates/a/src/generated/tests.rs",
        ]
    );
    assert_eq!(ALL, [WEB]);
    assert!(protocol.files("a = %").is_err());
}

/// Verifies: REQ-WEBPROTOCOL-1. Technique: partition. Oracle: specification.
/// A message named as the codecs' own module would write its codec into
/// another's file: `mod` and `others` are refused by name, and a message
/// of another name beside them is generated.
#[test]
fn a_message_named_as_the_codecs_own_module_is_refused() {
    let schema = |root: &str| {
        format!("; A side.\n{root} = a / b\n\n; One.\na = [0]\n\n; Another.\nb = [1]\n")
    };
    for root in ["mod", "others"] {
        let roots = [root];
        let options = Options {
            roots: &roots,
            ..PLAIN
        };
        assert_eq!(
            generate(&schema(root), &options),
            Err(Error::Reserved(root.to_owned())),
            "{root}"
        );
    }
    let options = Options {
        roots: &["other"],
        ..PLAIN
    };
    assert!(generate(&schema("other"), &options).is_ok());
    assert_eq!(
        Error::Reserved("mod".to_owned()).to_string(),
        "mod, named as a message, takes the name of the codecs' own module"
    );
}

/// Verifies: REQ-WEBPROTOCOL-15. Technique: partition. Oracle: specification.
/// The rules the options name a secret or public must each be an alias of
/// the schema, and none both; a member named as a secret whose rule is
/// none of the secrets is refused by its record and its name, whatever
/// record holds it.
#[test]
fn generating_refuses_a_rule_held_wrongly_and_a_name_its_rule_belies() {
    /// The schema's options, `confidential` and `public` named.
    fn with<'a>(confidential: &'a [&'a str], public: &'a [&'a str]) -> Options<'a> {
        Options {
            confidential,
            public,
            ..PLAIN
        }
    }
    let schema = "; A side.\nmessage = login / other\n\n\
                  ; A login.\nlogin = [0, password: password]\n\n\
                  ; Another.\nother = [1]\n\n; A password.\npassword = tstr .size (1..9)\n";
    assert!(generate(schema, &with(&["password"], &[])).is_ok());
    for (secrets, public, unheld) in [
        (&["nothing"][..], &[][..], "nothing"),
        (&["password"][..], &["login"][..], "login"),
        (&["message"][..], &[][..], "message"),
    ] {
        assert_eq!(
            generate(schema, &with(secrets, public)),
            Err(Error::Unheld(unheld.to_owned())),
            "{unheld}"
        );
    }
    assert_eq!(
        generate(schema, &with(&["password"], &["password"])),
        Err(Error::Both("password".to_owned()))
    );
    let unsecret = Error::Unsecret {
        record: "login".to_owned(),
        member: "password".to_owned(),
    };
    assert_eq!(generate(schema, &with(&[], &[])), Err(unsecret.clone()));
    let inside = "; A side.\nmessage = other / last\n\n; Another.\nother = [1, kept: kept]\n\n\
                  ; The last.\nlast = [2]\n\n\
                  ; Kept.\nkept = [secrets: [0*2 tstr .size (1..2)] / null]\n";
    assert_eq!(
        generate(inside, &PLAIN),
        Err(Error::Unsecret {
            record: "kept".to_owned(),
            member: "secrets".to_owned(),
        })
    );
    for (error, said) in [
        (
            Error::Unheld("nothing".to_owned()),
            "nothing, named as a secret or as public, is no alias of the schema",
        ),
        (
            Error::Both("password".to_owned()),
            "password is named both as a secret and as public",
        ),
        (
            unsecret,
            "login.password is named as a secret, and its rule is none of the secrets",
        ),
    ] {
        assert_eq!(error.to_string(), said);
    }
}

/// Verifies: REQ-WEBPROTOCOL-15, REQ-WEBPROTOCOL-16. Technique: partition. Oracle: specification.
/// A secret is generated as atomos-secret's `SecretString`, alone, as an
/// optional and in a list; a record that holds one, itself or through a
/// member's record, and a choice of such a record, derive `Debug` alone --
/// no `Clone`, no `PartialEq` --, every other definition all four; a
/// person's text and bytes are `wire::Personal`, and public ones plain;
/// and each member that holds a secret is documented as one in both
/// languages, the C++ holding it in a plain string.
#[test]
fn a_secret_is_generated_in_atomos_secret_s_type_and_its_holders_never_cloned() {
    let output = generate(EVERY_SHAPE, &GOLDEN).expect("generated");
    let types = &output.rust[0].1;
    let notes = |code: &str| code.matches(crate::model::SECRET_NOTE).count();
    let header = output
        .cpp
        .iter()
        .find(|(path, _)| path == "protocol.h")
        .expect("a header");
    assert_eq!((notes(types), notes(&header.1)), (4, 4));
    let declared = |name: &str| {
        let at = types
            .find(&format!("pub struct {name} {{"))
            .or_else(|| types.find(&format!("pub enum {name} {{")))
            .unwrap_or_else(|| panic!("{name} in {types}"));
        let derive_at = types[..at].rfind("#[derive(").expect("derived");
        let end = at + types[at..].find("\n}\n").expect("closed");
        (&types[derive_at..at], &types[at..end])
    };
    for (name, members) in [
        (
            "Login",
            &[
                "pub user: crate::wire::Personal<String>,",
                "pub password: atomos_secret::SecretString,",
                "pub maybe_password: Option<atomos_secret::SecretString>,",
                "pub passwords: Vec<atomos_secret::SecretString>,",
            ][..],
        ),
        (
            "Stored",
            &["pub password: atomos_secret::SecretString,"][..],
        ),
        ("Keep", &["pub login: Stored,"][..]),
        ("Message", &["Login(Box<Login>),", "Keep(Keep),"][..]),
    ] {
        let (derives, body) = declared(name);
        assert_eq!(derives, "#[derive(Debug)]\n", "{name}");
        for member in members {
            assert!(body.contains(member), "{name}: {member} in {body}");
        }
    }
    for (name, members) in [
        (
            "Every",
            &[
                "pub name: crate::wire::Personal<String>,",
                "pub blob: crate::wire::Personal<Vec<u8>>,",
                "pub names: Vec<crate::wire::Personal<String>>,",
                "pub maybe_name: Option<crate::wire::Personal<String>>,",
            ][..],
        ),
        (
            "Printed",
            &[
                "pub version: String,",
                "pub digest: Vec<u8>,",
                "pub versions: Vec<String>,",
            ][..],
        ),
        ("Part", &["Whole(Whole),"][..]),
    ] {
        let (derives, body) = declared(name);
        assert_eq!(
            derives, "#[derive(Debug, Clone, PartialEq, Eq)]\n",
            "{name}"
        );
        for member in members {
            assert!(body.contains(member), "{name}: {member} in {body}");
        }
    }
}

/// The rules of `schema` whose comment, its lines joined, holds a sentence
/// that begins with `words` in any case as whole words -- what follows is
/// the comment's end or no letter, digit or apostrophe (a comment is ASCII
/// alone, the reader refuses any other) -- "A secret.", "A secret,
/// whatever it holds.", "a secret: the token", "A secret -- the token"
/// alike, never "A secret's hint" --, in their names' order. A false hit
/// ("A secret key's length") fails the comparison loudly.
fn documented_as(schema: &str, words: &str) -> Vec<String> {
    let words = words.to_lowercase();
    let mut names: Vec<String> = read(schema)
        .expect("read")
        .rules
        .into_iter()
        .filter(|rule| {
            let joined = rule.documentation.join(" ").to_lowercase();
            joined.match_indices(&words).any(|(at, _)| {
                let before = joined[..at].trim_end();
                let after = joined[at + words.len()..].chars().next();
                (before.is_empty() || before.ends_with(['.', ':', ';', '!', '?']))
                    && after.is_none_or(|next| !(next.is_ascii_alphanumeric() || next == '\''))
            })
        })
        .map(|rule| rule.name)
        .collect();
    names.sort();
    names
}

/// The members of `schema` whose rule is one of `secrets`, directly or
/// through an alias of one, as `record.member`, in the schema's order.
fn secret_members(schema: &str, secrets: &[&str]) -> Vec<String> {
    let schema = read(schema).expect("read");
    let rules: std::collections::BTreeMap<&str, &Type> = schema
        .rules
        .iter()
        .map(|rule| (rule.name.as_str(), &rule.definition))
        .collect();
    let mut found = Vec::new();
    for rule in &schema.rules {
        let Type::Array { members, .. } = &rule.definition else {
            continue;
        };
        for member in members {
            if let Some(name) = &member.name
                && names_a_secret(&member.definition, &rules, secrets)
            {
                found.push(format!("{}.{name}", rule.name));
            }
        }
    }
    found
}

/// Whether `definition` names one of `secrets`, through a list, an
/// optional or an alias of one.
fn names_a_secret(
    definition: &Type,
    rules: &std::collections::BTreeMap<&str, &Type>,
    secrets: &[&str],
) -> bool {
    match definition {
        Type::Name { name, .. } => {
            secrets.contains(&name.as_str())
                || rules.get(name.as_str()).is_some_and(|aliased| {
                    matches!(aliased, Type::Name { .. }) && names_a_secret(aliased, rules, secrets)
                })
        }
        Type::Choice(alternatives) => alternatives
            .iter()
            .any(|alternative| names_a_secret(alternative, rules, secrets)),
        Type::Array { members, .. } => members
            .iter()
            .any(|member| names_a_secret(&member.definition, rules, secrets)),
        _ => false,
    }
}

/// Each of `members`, as `record.member`, whose generated type in `types`,
/// the Rust of `mod.rs`, is not atomos-secret's alone, in a list or as an
/// optional: each with the type it has.
fn plain_secrets(types: &str, members: &[String]) -> Vec<String> {
    const SECRET: &str = "atomos_secret::SecretString";
    let mut plain = Vec::new();
    for member in members {
        let (record, name) = member.split_once('.').expect("record.member");
        let opening = format!("pub struct {} {{\n", upper_camel(record));
        let at = types.find(&opening).unwrap_or_else(|| panic!("{record}")) + opening.len();
        let body = &types[at..at + types[at..].find("\n}\n").expect("closed")];
        let declaration = format!("    pub {}: ", snake(name));
        let declared = body
            .lines()
            .find_map(|line| line.strip_prefix(&declaration))
            .and_then(|kind| kind.strip_suffix(','))
            .unwrap_or_else(|| panic!("{member} in {body}"));
        if ![
            SECRET.to_owned(),
            format!("Option<{SECRET}>"),
            format!("Vec<{SECRET}>"),
        ]
        .iter()
        .any(|held| held == declared)
        {
            plain.push(format!("{member}: {declared}"));
        }
    }
    plain
}

/// Verifies: REQ-WEBPROTOCOL-15. Technique: partition. Oracle: specification.
/// Every member of the tree's seam protocol whose rule is a secret --
/// read from the schema's syntax, apart from the generator's model -- is
/// generated in atomos-secret's type: the password of an HTTP login, the
/// authenticator's PIN and a value the password manager fills; and the
/// rules the schema's comments call "A secret." and "Public." are the ones
/// the options name so, the comments being no second list the options can
/// drift from. The breakers: the same code with the secret's type made
/// plain text, which the check finds at each of them, and a rule called a
/// secret that the options do not name, which the comparison finds.
/// Escape: ESC-59.
#[test]
fn every_secret_of_the_seam_protocol_is_generated_in_atomos_secret_s_type() {
    let schema = include_str!("../../atomos-web-protocol/protocol.cddl");
    let sorted = |names: &[&str]| {
        let mut names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
        names.sort();
        names
    };
    assert_eq!(
        documented_as(schema, "A secret"),
        sorted(WEB.options.confidential)
    );
    assert_eq!(documented_as(schema, "Public"), sorted(WEB.options.public));
    // A rule called a secret in each form a comment says it in, and one
    // whose comment names a secret in passing, which is none.
    let drifted = format!(
        "{schema}\n; A token. A secret.\ntoken = tstr .size (1..8)\n\n\
         ; A secret, whatever it holds.\nheld = tstr .size (1..8)\n\n\
         ; A site's mark. a secret: the cookie it sets.\nmark = tstr .size (1..8)\n\n\
         ; A secret\nbare = tstr .size (1..8)\n\n\
         ; A secret -- the token.\ndashed = tstr .size (1..8)\n\n\
         ; A secret; whatever the field takes.\nfield = tstr .size (1..8)\n\n\
         ; A secret's hint, no secret itself.\nhint = tstr .size (1..8)\n"
    );
    assert_eq!(
        documented_as(&drifted, "A secret"),
        [
            "bare",
            "dashed",
            "field",
            "filled-value",
            "held",
            "mark",
            "password",
            "pin",
            "token"
        ]
    );
    let members = secret_members(schema, WEB.options.confidential);
    assert_eq!(
        members,
        [
            "credentials.password",
            "webauthn-pin.pin",
            "field-value.value"
        ]
    );
    let files = WEB.files(schema).expect("generated");
    let types = &files
        .iter()
        .find(|(path, _)| path.ends_with("/mod.rs") && !path.contains("/codec/"))
        .expect("mod.rs")
        .1;
    assert_eq!(plain_secrets(types, &members), Vec::<String>::new());
    let plain = types.replace(
        "atomos_secret::SecretString",
        "crate::wire::Personal<String>",
    );
    assert_eq!(
        plain_secrets(&plain, &members),
        [
            "credentials.password: crate::wire::Personal<String>",
            "webauthn-pin.pin: crate::wire::Personal<String>",
            "field-value.value: crate::wire::Personal<String>",
        ]
    );
}

/// Verifies: REQ-WEBPROTOCOL-1, REQ-WEBPROTOCOL-10. Technique: partition. Oracle: approved.
/// The code generated from a schema of every shape, both languages, is the
/// approved code: a change of the generators shows in review as a change
/// of these files. Each states the schema's FNV-1a of 128 bits.
#[test]
fn the_code_generated_from_every_shape_is_the_approved_code() {
    let output = generate(EVERY_SHAPE, &GOLDEN).expect("generated");
    let hash =
        atomos_checksum::fnv::hash128(EVERY_SHAPE.as_bytes(), atomos_checksum::fnv::START128);
    let digest: String = hash
        .to_be_bytes()
        .iter()
        .take(4)
        .map(|byte| format!("0x{byte:02x}"))
        .collect::<Vec<_>>()
        .join(", ");
    for (name, code) in output.rust.iter().chain(&output.cpp) {
        if name == "mod.rs" || name == "protocol.h" {
            assert!(code.contains(&digest), "{name} states the digest");
        }
        let path = format!(
            "{}/tests/golden/every-shape/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        atomos_testkit::golden::held(path, code);
    }
}

/// Verifies: REQ-WEBPROTOCOL-1, REQ-WEBPROTOCOL-10. Technique: partition. Oracle: approved.
/// The C++ generated from a protocol of two sides, a message of each its
/// own choice, is the approved code: the form the browser's seam protocol
/// takes, whose differential and fuzz tests decode each vector as the side
/// it names -- a root of one side alone is every shape's. Its Rust is the
/// browser's protocol's own, which the lint stage holds to its schema.
#[test]
fn the_c_plus_plus_generated_from_two_sides_is_the_approved_code() {
    let output = generate(TWO_SIDES, &TWO_SIDED).expect("generated");
    let test = output
        .cpp
        .iter()
        .find(|(name, _)| name == "protocol_unittest.cc")
        .expect("a test");
    for root in TWO_SIDED.roots {
        assert!(
            test.1.contains(&format!("root == \"{root}\"")),
            "the test decodes a vector as {root}"
        );
    }
    for (name, code) in &output.cpp {
        let path = format!(
            "{}/tests/golden/two-sides/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        atomos_testkit::golden::held(path, code);
    }
}

/// Verifies: REQ-WEBPROTOCOL-1. Technique: boundary. Oracle: specification.
/// The C++ is laid out in Chromium's style, whose lines take at most 80
/// columns: of every shape, and of names so long that each call, each
/// list and each declaration breaks.
#[test]
fn every_line_of_the_generated_c_plus_plus_fits_chromium_s_columns() {
    let long = "; What one side says.\nmessage-of-a-protocol-with-long-names = \
                announcement-of-a-thing-with-a-long-name / nothing-at-all\n\n\
                ; An announcement.\nannouncement-of-a-thing-with-a-long-name = [0, \
                the-first-member-with-a-long-name: [0*4 tstr .size (0..16)], \
                the-second-member-with-a-long-name: uint .le 4294967295 / null, \
                the-third-member-with-a-long-name: sealed-file]\n\n\
                ; Nothing.\nnothing-at-all = [1]\n\n\
                ; A file.\nsealed-file = uint .le 252\n";
    for (text, options) in [
        (EVERY_SHAPE, GOLDEN),
        (
            long,
            Options {
                roots: &["message-of-a-protocol-with-long-names"],
                ..PLAIN
            },
        ),
    ] {
        let output = generate(text, &options).expect("generated");
        for (name, code) in &output.cpp {
            for (number, line) in code.lines().enumerate() {
                assert!(
                    line.chars().count() <= crate::layout::COLUMNS,
                    "{name}:{}: {line}",
                    number + 1
                );
            }
        }
    }
}

/// Verifies: REQ-WEBPROTOCOL-1. Technique: partition. Oracle: specification.
/// A comment's empty line between two of its lines stays an empty line of
/// the documentation each language's code carries: `///` in Rust, `//` in
/// C++.
#[test]
fn an_empty_line_of_a_comment_stays_in_the_code_of_both_languages() {
    let text = "; What one side says.\n;\n; Each a record.\nmessage = ping / pong\n\n\
                ; A ping.\nping = [0]\n\n; A pong.\npong = [1]\n";
    let output = generate(text, &PLAIN).expect("generated");
    for (files, mark) in [(&output.rust, "///"), (&output.cpp, "//")] {
        let wanted = [
            format!("{mark} What one side says."),
            mark.to_owned(),
            format!("{mark} Each a record."),
        ];
        let found = files.iter().any(|(_, code)| {
            let lines: Vec<&str> = code.lines().map(str::trim_start).collect();
            lines.windows(3).any(|three| three == wanted)
        });
        assert!(found, "{mark}: {files:?}");
    }
}

/// Verifies: REQ-WEBPROTOCOL-1, REQ-WEBPROTOCOL-10. Technique: partition. Oracle: specification.
/// A list that may be absent is reached through its optional in C++ in
/// parentheses, so that the loop over its members and the reading of
/// each bind to the list and not to the optional: `(*item.ids)` where it
/// is written, `(*out.ids)` where it is read.
#[test]
fn an_optional_list_is_reached_through_its_optional_in_parentheses() {
    let text = "; What one side says.\nmessage = ping / pong\n\n\
                ; A ping.\nping = [0, ids: [0*4 bool] / null]\n\n; A pong.\npong = [1]\n";
    let output = generate(text, &PLAIN).expect("generated");
    let Some((_, source)) = output.cpp.iter().find(|(name, _)| name == "protocol.cc") else {
        panic!("no protocol.cc in {:?}", output.cpp);
    };
    assert!(source.contains("for (const auto& "), "{source}");
    assert!(source.contains(" : (*item.ids)) {"), "{source}");
    assert!(source.contains("(*out.ids)"), "{source}");
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-WEBPROTOCOL-1. Technique: property. Oracle: invariant.
    /// Any text is read or refused, never a panic, a refusal at a line and
    /// column within the text.
    #[test]
    fn any_text_is_read_or_refused_within_it(text in any::<String>()) {
        if let Err(refused) = read(&text) {
            prop_assert!(refused.at.line() >= 1 && refused.at.offset() <= text.len());
        }
    }

    /// Verifies: REQ-WEBPROTOCOL-1, REQ-WEBPROTOCOL-2. Technique: property. Oracle: invariant.
    /// Text made of CDDL's own tokens is read or refused, and what is read
    /// is generated or refused by the model, never a panic.
    #[test]
    fn any_text_of_cddl_s_tokens_is_generated_or_refused(
        tokens in proptest::collection::vec(
            proptest::sample::select(vec![
                "a", "b", "holder", "=", "/", "[", "]", "(", ")", "&", ",", ":", "*", "?", "+",
                "0", "1", "3", "-1", "..", "uint", "tstr", "bool", "null", ".size", ".le",
                "sealed-file", "socket", "\n", "; x\n",
            ]),
            0..40,
        )
    ) {
        let text = tokens.join(" ");
        let _ = generate(&text, &PLAIN);
    }
}
