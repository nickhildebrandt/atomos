// SPDX-License-Identifier: Apache-2.0

//! What a caller admits, and what no caller does: each bound at its edge
//! and past it, every refusal of what the input holds -- text that is no
//! UTF-8, a key twice, a tag or a float not admitted -- and a form required
//! of the input or of what is written.

mod common;

use atomos_cbor::{
    Admission, Departure, Error, Fault, Form, Value, read, read_discarding, read_first, write,
};

use common::{ADMIT_ALL, array, bytes, integer, map, not_in, tag, text};

/// `fault` at `at`.
const fn refused(at: usize, fault: Fault) -> Error {
    Error::new(at, fault)
}

/// [`ADMIT_ALL`], but nesting at most `depth` deep.
const fn at_most(depth: u8) -> Admission<'static> {
    Admission { depth, ..ADMIT_ALL }
}

/// Arrays, maps and tags count alike towards the depth: what the caller
/// admits is read, one level more is refused at the head that would go
/// deeper -- CTAP2's four levels among them.
///
/// Verifies: REQ-CBOR-4. Technique: boundary. Oracle: specification.
#[test]
fn items_nested_past_the_admitted_depth_are_refused_at_the_head_that_goes_deeper() {
    assert_eq!(
        read(&bytes("01"), &at_most(0)).map(|decoded| decoded.value),
        Ok(integer(1))
    );
    for (encoding, at) in [("80", 0), ("a0", 0), ("c000", 0)] {
        assert_eq!(
            read(&bytes(encoding), &at_most(0)),
            Err(refused(at, Fault::TooDeep))
        );
    }
    assert_eq!(
        read(&bytes("8180"), &at_most(1)),
        Err(refused(1, Fault::TooDeep))
    );
    assert_eq!(
        read(&bytes("a101c000"), &at_most(1)),
        Err(refused(2, Fault::TooDeep))
    );
    let four = bytes("a1018181a100f6");
    assert_eq!(
        read(&four, &at_most(4)).map(|decoded| decoded.value),
        Ok(map(vec![(
            integer(1),
            array(vec![array(vec![map(vec![(integer(0), Value::Null)])])])
        )]))
    );
    assert_eq!(read(&four, &at_most(3)), Err(refused(4, Fault::TooDeep)));
}

/// An input longer than the admitted length is refused at the bound;
/// within it the item reads, and where the first item would end past the
/// bound in an input that goes on, it is too long, not cut short.
///
/// Verifies: REQ-CBOR-4. Technique: boundary. Oracle: specification.
#[test]
fn an_item_longer_than_admitted_is_refused_at_the_bound() {
    let input = bytes("4401020304");
    let exactly = Admission {
        length: 5,
        ..ADMIT_ALL
    };
    let shorter = Admission {
        length: 4,
        ..ADMIT_ALL
    };
    assert_eq!(
        read(&input, &exactly).map(|decoded| decoded.value),
        Ok(Value::from(bytes("01020304")))
    );
    assert_eq!(read(&input, &shorter), Err(refused(4, Fault::TooLong)));
    assert_eq!(
        read_first(&input, &shorter),
        Err(refused(4, Fault::TooLong))
    );
    assert_eq!(
        read_first(&bytes("830102"), &shorter),
        Err(refused(3, Fault::CutShort))
    );
    let first = read_first(&bytes("4401020304ff"), &exactly).expect("the first item");
    assert_eq!(first.1, 5);
    // A head that states more than the bound, the bytes there or not.
    assert_eq!(
        read_first(&bytes("5a0000ffff00"), &shorter),
        Err(refused(4, Fault::TooLong))
    );
    assert_eq!(
        read(&bytes("5a0000ff"), &shorter),
        Err(refused(4, Fault::CutShort))
    );
}

/// Arrays and maps whose heads state counts the input cannot hold, nested
/// as deep as admitted over a mebibyte of items, are read as far as the
/// input goes and refused cut short at its end: no head is believed of its
/// count, so no container makes room for it -- each of the 255 would have
/// made room for the bytes left at once.
///
/// Verifies: REQ-CBOR-4. Technique: boundary. Oracle: specification.
#[test]
fn heads_stating_counts_the_input_cannot_hold_are_read_to_its_end_and_refused() {
    for head in ["9bffffffffffffffff", "bbffffffffffffffff"] {
        let mut input = bytes(&head.repeat(usize::from(u8::MAX)));
        input.resize(1 << 20, 0);
        assert_eq!(
            read(&input, &ADMIT_ALL),
            Err(refused(1 << 20, Fault::CutShort)),
            "{head}"
        );
    }
}

/// A text string is refused at its first byte that is not UTF-8 --
/// a byte no character begins with, a sequence cut short, an overlong
/// form, a surrogate -- and read where all of it is.
///
/// Verifies: REQ-CBOR-5. Technique: partition. Oracle: specification.
#[test]
fn a_text_string_is_refused_at_its_first_byte_that_is_not_utf_8() {
    for (encoding, at) in [
        ("62c328", 1),
        ("6361ff62", 2),
        ("62c080", 1),
        ("63eda080", 1),
        ("6261e2", 2),
    ] {
        assert_eq!(
            read(&bytes(encoding), &ADMIT_ALL),
            Err(refused(at, Fault::TextNotUtf8)),
            "{encoding}"
        );
    }
    assert_eq!(
        read(&bytes("63e282ac"), &ADMIT_ALL).map(|decoded| decoded.value),
        Ok(text("\u{20ac}"))
    );
}

/// A map whose keys are equivalent (RFC 8949 section 5.6.1) is refused at
/// the later key that repeats an earlier one: the same encoding twice,
/// one integer in two writings, `0.0` and `-0.0`, two NaNs of one payload,
/// and a key repeated after another.
///
/// Verifies: REQ-CBOR-5. Technique: partition. Oracle: specification.
#[test]
fn a_map_with_a_key_twice_is_refused_at_the_later_key() {
    for (encoding, at) in [
        ("a201000100", 3),
        ("a20100180100", 3),
        ("a2f9000000f9800000", 5),
        ("a2f97e0000f9fe0000", 5),
        ("a3010002000100", 5),
        ("a3626b3100617600626b3100", 8),
    ] {
        assert_eq!(
            read(&bytes(encoding), &ADMIT_ALL),
            Err(refused(at, Fault::DuplicateKey)),
            "{encoding}"
        );
    }
    assert_eq!(
        read(&bytes("a2f9000000f93c0000"), &ADMIT_ALL)
            .map(|decoded| decoded.value.as_map().map(atomos_cbor::Map::len)),
        Ok(Some(2))
    );
}

/// A tag is read where its number is admitted, as its number and content,
/// and refused at its head where it is not -- outermost or nested.
///
/// Verifies: REQ-CBOR-6. Technique: partition. Oracle: specification.
#[test]
fn a_tag_is_read_only_where_its_number_is_admitted() {
    let some = Admission {
        tags: &[24],
        ..ADMIT_ALL
    };
    assert_eq!(
        read(&bytes("d8184101"), &some).map(|decoded| decoded.value),
        Ok(tag(24, Value::from(bytes("01"))))
    );
    assert_eq!(
        read(&bytes("c06161"), &some),
        Err(refused(0, Fault::TagNotAdmitted(0)))
    );
    assert_eq!(
        read(&bytes("8201d9d9f700"), &some),
        Err(refused(2, Fault::TagNotAdmitted(55799)))
    );
}

/// A tag admitted is read as its number and any content, its own rules
/// left to the caller that admits it: a bignum with a leading zero, which
/// section 3.4.3 would write without it, and an epoch time holding text,
/// which section 3.4.2 does not take, read as they stand, the bignum in
/// the deterministic form; each is written back as it was read.
///
/// Verifies: REQ-CBOR-6, REQ-CBOR-8. Technique: partition. Oracle: specification.
#[test]
fn an_admitted_tag_is_read_as_its_number_and_any_content() {
    let admitted = Admission {
        tags: &[1, 2],
        ..ADMIT_ALL
    };
    for (encoding, value) in [
        ("c2420001", tag(2, Value::from(bytes("0001")))),
        ("c16178", tag(1, text("x"))),
    ] {
        let decoded = read(&bytes(encoding), &admitted).expect("an admitted tag");
        assert_eq!(decoded.value, value, "{encoding}");
        assert_eq!(
            decoded.forms.departure(Form::Deterministic),
            None,
            "{encoding}"
        );
        assert_eq!(
            write(&value, Form::Deterministic),
            Ok(bytes(encoding)),
            "{encoding}"
        );
    }
}

/// CTAP2's admission is stated once: a message of the length given, four
/// levels, no tag, no float and the canonical form -- each refused past
/// its edge, and what is within them read.
///
/// Verifies: REQ-CBOR-4, REQ-CBOR-6, REQ-CBOR-7. Technique: boundary. Oracle: specification.
#[test]
fn ctap2_s_admission_is_four_levels_no_tag_no_float_and_its_canonical_form() {
    let ctap2 = Admission::ctap2(8);
    assert_eq!(
        read(&bytes("8181818100"), &ctap2).map(|decoded| decoded.value),
        Ok(array(vec![array(vec![array(vec![array(vec![integer(
            0
        )])])])]))
    );
    for (encoding, error) in [
        ("818181818100", refused(4, Fault::TooDeep)),
        ("480102030405060708", refused(8, Fault::TooLong)),
        ("c06161", refused(0, Fault::TagNotAdmitted(0))),
        ("f93e00", refused(0, Fault::FloatNotAdmitted)),
        (
            "1817",
            refused(0, not_in(Form::Ctap2Canonical, Departure::LongerArgument)),
        ),
        (
            "a2811864008120f6",
            refused(5, not_in(Form::Ctap2Canonical, Departure::KeyOutOfOrder)),
        ),
    ] {
        assert_eq!(read(&bytes(encoding), &ctap2), Err(error), "{encoding}");
    }
}

/// A floating-point value is read only where floats are admitted, in any
/// of its three widths, and refused at its head where they are not.
///
/// Verifies: REQ-CBOR-6. Technique: partition. Oracle: specification.
#[test]
fn a_float_is_read_only_where_floats_are_admitted() {
    let none = Admission {
        floats: false,
        ..ADMIT_ALL
    };
    for encoding in ["f93e00", "fa3fc00000", "fb3ff8000000000000"] {
        assert_eq!(
            read(&bytes(encoding), &ADMIT_ALL).map(|decoded| decoded.value),
            Ok(common::float(1.5)),
            "{encoding}"
        );
        assert_eq!(
            read(&bytes(encoding), &none),
            Err(refused(0, Fault::FloatNotAdmitted)),
            "{encoding}"
        );
    }
    assert_eq!(
        read(&bytes("81f93e00"), &none),
        Err(refused(1, Fault::FloatNotAdmitted))
    );
}

/// Simple values of no meaning of their own are read, in one byte below
/// 24 and in two from 32.
///
/// Verifies: REQ-CBOR-1. Technique: boundary. Oracle: specification.
#[test]
fn a_simple_value_is_read_in_one_byte_below_24_and_in_two_from_32() {
    for (encoding, number) in [("e0", 0), ("f3", 19), ("f820", 32), ("f8ff", 255)] {
        let value = read(&bytes(encoding), &ADMIT_ALL)
            .expect("a simple value")
            .value;
        assert_eq!(
            value,
            Value::Simple(atomos_cbor::Simple::new(number).expect("simple"))
        );
    }
}

/// Where an input departs from a form first, and how, if it does.
type Expected = Option<(usize, Departure)>;

/// A required form refuses the first departure from it found in the
/// input's order, each kind of departure where it stands -- an item's head
/// before its place among a map's keys; the form not required, the input
/// reads and the departure is reported, the same error.
///
/// Verifies: REQ-CBOR-7. Technique: decision-table. Oracle: specification.
#[test]
fn a_required_form_refuses_the_first_departure_and_an_unrequired_one_reports_it() {
    use Departure::{KeyOutOfOrder, LongerArgument, LongerFloat, Tag};
    use Form::{Ctap2Canonical, Deterministic};
    let cases: &[(&str, Expected, Expected)] = &[
        ("1817", Some((0, LongerArgument)), Some((0, LongerArgument))),
        (
            "3a0000ffff",
            Some((0, LongerArgument)),
            Some((0, LongerArgument)),
        ),
        (
            "8201590001ff",
            Some((2, LongerArgument)),
            Some((2, LongerArgument)),
        ),
        (
            "8299000001",
            Some((1, LongerArgument)),
            Some((1, LongerArgument)),
        ),
        ("fa3fc00000", Some((0, LongerFloat)), Some((0, LongerFloat))),
        ("c06161", None, Some((0, Tag))),
        ("d8006161", Some((0, LongerArgument)), Some((0, Tag))),
        (
            "a202000100",
            Some((3, KeyOutOfOrder)),
            Some((3, KeyOutOfOrder)),
        ),
        ("a2811864008120f6", None, Some((5, KeyOutOfOrder))),
        // The second key, at byte 5, is out of order in both forms; its
        // head inside, longer than it needs at byte 6, is found first.
        (
            "a28200000081180100",
            Some((6, LongerArgument)),
            Some((6, LongerArgument)),
        ),
        ("a28120f6811864f6", Some((4, KeyOutOfOrder)), None),
        ("a2010061610f", None, None),
    ];
    for &(encoding, deterministic, ctap2) in cases {
        let input = bytes(encoding);
        let decoded = read(&input, &ADMIT_ALL)
            .unwrap_or_else(|error| panic!("{encoding}: {}", atomos_error::said(&error)));
        for (form, expected) in [(Deterministic, deterministic), (Ctap2Canonical, ctap2)] {
            let expected = expected.map(|(at, departure)| refused(at, not_in(form, departure)));
            assert_eq!(decoded.forms.departure(form), expected, "{encoding} {form}");
            let required = Admission {
                form: Some(form),
                ..ADMIT_ALL
            };
            assert_eq!(
                read(&input, &required),
                expected.map_or_else(|| Ok(decoded.clone()), Err),
                "{encoding} {form}"
            );
        }
    }
}

/// CTAP2's form allows no tag: a value that holds one is refused at the
/// byte its first tag's head would be written at -- in an array, inside a
/// map's key, which is written apart first, and one tag inside another --
/// and is written in the deterministic form.
///
/// Verifies: REQ-CBOR-8. Technique: partition. Oracle: specification.
#[test]
fn a_tag_is_refused_in_ctap2_s_form_at_the_byte_it_would_be_written_at() {
    let in_array = array(vec![integer(1), tag(2, Value::Bytes(Vec::new()))]);
    let in_key = map(vec![
        (integer(1), integer(0)),
        (tag(0, text("x")), integer(0)),
    ]);
    let nested = array(vec![tag(24, tag(32, text("y")))]);
    for (value, at, deterministic) in [
        (in_array, 2, "8201c240"),
        (in_key, 3, "a20100c0617800"),
        (nested, 1, "81d818d8206179"),
    ] {
        assert_eq!(
            write(&value, Form::Ctap2Canonical),
            Err(refused(at, not_in(Form::Ctap2Canonical, Departure::Tag)))
        );
        assert_eq!(write(&value, Form::Deterministic), Ok(bytes(deterministic)));
    }
}

/// Every fault and departure says what it is, at the byte it was found
/// at.
///
/// Verifies: REQ-CBOR-2. Technique: partition. Oracle: specification.
#[test]
fn every_fault_says_what_it_is_and_where() {
    let cases = [
        (Fault::CutShort, "an item cut short at byte 3"),
        (Fault::TooLong, "an item longer than admitted at byte 3"),
        (Fault::TrailingBytes, "bytes after the item at byte 3"),
        (
            Fault::ReservedAdditionalInformation,
            "additional information RFC 8949 reserves at byte 3",
        ),
        (Fault::IndefiniteLength, "an indefinite length at byte 3"),
        (
            Fault::IndefiniteIntegerOrTag,
            "an integer or a tag of indefinite length at byte 3",
        ),
        (Fault::StrayBreak, "a break with nothing to end at byte 3"),
        (
            Fault::SimpleValueInTwoBytes,
            "a simple value below 32 in two bytes at byte 3",
        ),
        (
            Fault::TextNotUtf8,
            "a text string that is not UTF-8 at byte 3",
        ),
        (Fault::DuplicateKey, "a map key twice at byte 3"),
        (
            Fault::TooDeep,
            "items nested deeper than admitted at byte 3",
        ),
        (
            Fault::TagNotAdmitted(7),
            "tag 7, which is not admitted at byte 3",
        ),
        (
            Fault::FloatNotAdmitted,
            "a floating-point value, where none is admitted at byte 3",
        ),
        (
            not_in(Form::Deterministic, Departure::LongerArgument),
            "an argument in more bytes than it needs, which the deterministic form does not allow at byte 3",
        ),
        (
            not_in(Form::Deterministic, Departure::LongerFloat),
            "a floating-point value wider than it needs, which the deterministic form does not allow at byte 3",
        ),
        (
            not_in(Form::Ctap2Canonical, Departure::KeyOutOfOrder),
            "a map key out of order, which the CTAP2 canonical form does not allow at byte 3",
        ),
        (
            not_in(Form::Ctap2Canonical, Departure::Tag),
            "a tag, which the CTAP2 canonical form does not allow at byte 3",
        ),
    ];
    for (fault, said) in cases {
        assert_eq!(refused(3, fault).to_string(), said);
    }
}

/// Each value read and let go of where an input is refused is handed to
/// the caller's discarding before it is dropped -- an array's items read
/// before the fault, nested or not, a map's pairs and the key read before
/// a fault of its value or of its order, the pairs of a key twice, the
/// whole item before trailing bytes -- and nothing where nothing was read;
/// the refusal is [`read`]'s.
///
/// Verifies: REQ-CBOR-12. Technique: partition. Oracle: specification.
#[test]
fn every_value_let_go_of_on_a_refusal_is_handed_to_the_caller_first() {
    let deterministic = Admission {
        form: Some(Form::Deterministic),
        ..ADMIT_ALL
    };
    let (a, b, c) = (text("a"), text("b"), text("c"));
    let cases = [
        (
            "82 6161 ff",
            ADMIT_ALL,
            refused(3, Fault::StrayBreak),
            vec![a.clone()],
        ),
        (
            "82 81 6161 ff",
            ADMIT_ALL,
            refused(4, Fault::StrayBreak),
            vec![array(vec![a.clone()])],
        ),
        (
            "a2 6161 6162 ff",
            ADMIT_ALL,
            refused(5, Fault::StrayBreak),
            vec![a.clone(), b.clone()],
        ),
        (
            "a2 6161 6162 6163 ff",
            ADMIT_ALL,
            refused(7, Fault::StrayBreak),
            vec![a.clone(), b.clone(), c],
        ),
        (
            "a2 6162 01 6161 02",
            deterministic,
            refused(4, not_in(Form::Deterministic, Departure::KeyOutOfOrder)),
            vec![b, integer(1), a.clone()],
        ),
        (
            "a2 6161 01 6161 02",
            ADMIT_ALL,
            refused(4, Fault::DuplicateKey),
            vec![a.clone(), integer(1), a.clone(), integer(2)],
        ),
        (
            "6161 00",
            ADMIT_ALL,
            refused(2, Fault::TrailingBytes),
            vec![a],
        ),
        ("ff", ADMIT_ALL, refused(0, Fault::StrayBreak), Vec::new()),
    ];
    for (input, admission, error, held) in cases {
        let input = bytes(input);
        let mut discarded = Vec::new();
        let refusal = read_discarding(&input, &admission, &mut |value| {
            discarded.push(std::mem::replace(value, Value::Null));
        });
        assert_eq!(refusal, Err(error), "{input:02x?}");
        assert_eq!(read(&input, &admission), Err(error), "{input:02x?}");
        assert_eq!(discarded, held, "{input:02x?}");
    }
}
