// SPDX-License-Identifier: Apache-2.0

//! RFC 8949's own examples: appendix A's data items, read as the values
//! they encode and written back where their encoding is the preferred one;
//! appendix F's items that are not well-formed, each refused with the fault
//! its kind is; and section 4.2's keys in order.

mod common;

use atomos_cbor::{
    Admission, Departure, Error, Fault, Form, Simple, Value, read, read_first, write,
};

use common::{ADMIT_ALL, array, bytes, float, integer, map, not_in, tag, text};

/// Appendix A's examples of definite length: each item's encoding, its
/// value, and whether the encoding is the preferred one -- all but the
/// infinities and NaN written in a wider float than they need.
fn examples() -> Vec<(&'static str, Value, bool)> {
    [numbers(), the_rest()].concat()
}

/// Appendix A's integers and floats.
fn numbers() -> Vec<(&'static str, Value, bool)> {
    vec![
        ("00", integer(0), true),
        ("01", integer(1), true),
        ("0a", integer(10), true),
        ("17", integer(23), true),
        ("1818", integer(24), true),
        ("1819", integer(25), true),
        ("1864", integer(100), true),
        ("1903e8", integer(1000), true),
        ("1a000f4240", integer(1_000_000), true),
        ("1b000000e8d4a51000", integer(1_000_000_000_000), true),
        (
            "1bffffffffffffffff",
            integer(18_446_744_073_709_551_615),
            true,
        ),
        (
            "c249010000000000000000",
            tag(2, Value::from(bytes("010000000000000000"))),
            true,
        ),
        (
            "3bffffffffffffffff",
            integer(-18_446_744_073_709_551_616),
            true,
        ),
        (
            "c349010000000000000000",
            tag(3, Value::from(bytes("010000000000000000"))),
            true,
        ),
        ("20", integer(-1), true),
        ("29", integer(-10), true),
        ("3863", integer(-100), true),
        ("3903e7", integer(-1000), true),
        ("f90000", float(0.0), true),
        ("f98000", float(-0.0), true),
        ("f93c00", float(1.0), true),
        ("fb3ff199999999999a", float(1.1), true),
        ("f93e00", float(1.5), true),
        ("f97bff", float(65504.0), true),
        ("fa47c35000", float(100_000.0), true),
        ("fa7f7fffff", float(3.402_823_466_385_288_6e38), true),
        ("fb7e37e43c8800759c", float(1.0e300), true),
        ("f90001", float(5.960_464_477_539_063e-8), true),
        ("f90400", float(0.000_061_035_156_25), true),
        ("f9c400", float(-4.0), true),
        ("fbc010666666666666", float(-4.1), true),
        ("f97c00", float(f64::INFINITY), true),
        ("f97e00", float(f64::NAN), true),
        ("f9fc00", float(f64::NEG_INFINITY), true),
        ("fa7f800000", float(f64::INFINITY), false),
        ("fa7fc00000", float(f64::NAN), false),
        ("faff800000", float(f64::NEG_INFINITY), false),
        ("fb7ff0000000000000", float(f64::INFINITY), false),
        ("fb7ff8000000000000", float(f64::NAN), false),
        ("fbfff0000000000000", float(f64::NEG_INFINITY), false),
    ]
}

/// Appendix A's simple values, tagged items, strings, arrays and maps.
fn the_rest() -> Vec<(&'static str, Value, bool)> {
    let one_to_twenty_five = (1..=25).map(integer).collect();
    vec![
        ("f4", Value::Bool(false), true),
        ("f5", Value::Bool(true), true),
        ("f6", Value::Null, true),
        ("f7", Value::Undefined, true),
        ("f0", Value::Simple(Simple::new(16).expect("simple")), true),
        (
            "f8ff",
            Value::Simple(Simple::new(255).expect("simple")),
            true,
        ),
        (
            "c074323031332d30332d32315432303a30343a30305a",
            tag(0, text("2013-03-21T20:04:00Z")),
            true,
        ),
        ("c11a514b67b0", tag(1, integer(1_363_896_240)), true),
        ("c1fb41d452d9ec200000", tag(1, float(1_363_896_240.5)), true),
        (
            "d74401020304",
            tag(23, Value::from(bytes("01020304"))),
            true,
        ),
        (
            "d818456449455446",
            tag(24, Value::from(bytes("6449455446"))),
            true,
        ),
        (
            "d82076687474703a2f2f7777772e6578616d706c652e636f6d",
            tag(32, text("http://www.example.com")),
            true,
        ),
        ("40", Value::Bytes(Vec::new()), true),
        ("4401020304", Value::from(bytes("01020304")), true),
        ("60", text(""), true),
        ("6161", text("a"), true),
        ("6449455446", text("IETF"), true),
        ("62225c", text("\"\\"), true),
        ("62c3bc", text("\u{fc}"), true),
        ("63e6b0b4", text("\u{6c34}"), true),
        ("64f0908591", text("\u{10151}"), true),
        ("80", array(vec![]), true),
        (
            "83010203",
            array(vec![integer(1), integer(2), integer(3)]),
            true,
        ),
        (
            "8301820203820405",
            array(vec![
                integer(1),
                array(vec![integer(2), integer(3)]),
                array(vec![integer(4), integer(5)]),
            ]),
            true,
        ),
        (
            "98190102030405060708090a0b0c0d0e0f101112131415161718181819",
            array(one_to_twenty_five),
            true,
        ),
        ("a0", map(vec![]), true),
        (
            "a201020304",
            map(vec![(integer(1), integer(2)), (integer(3), integer(4))]),
            true,
        ),
        (
            "a26161016162820203",
            map(vec![
                (text("a"), integer(1)),
                (text("b"), array(vec![integer(2), integer(3)])),
            ]),
            true,
        ),
        (
            "826161a161626163",
            array(vec![text("a"), map(vec![(text("b"), text("c"))])]),
            true,
        ),
        (
            "a56161614161626142616361436164614461656145",
            map(["a", "b", "c", "d", "e"]
                .into_iter()
                .map(|key| (text(key), text(&key.to_uppercase())))
                .collect()),
            true,
        ),
    ]
}

/// Every example of appendix A of definite length reads as the value it
/// encodes, in both forms where its encoding is the preferred one -- and
/// then each form writes it as the very bytes -- and departing from both
/// at its first byte where it is a float wider than it needs.
///
/// Verifies: REQ-CBOR-1, REQ-CBOR-7, REQ-CBOR-8. Technique: partition. Oracle: specification.
#[test]
fn every_example_of_appendix_a_reads_as_its_value_and_writes_back_when_preferred() {
    for (encoding, value, preferred) in examples() {
        let input = bytes(encoding);
        let decoded = read(&input, &ADMIT_ALL)
            .unwrap_or_else(|error| panic!("{encoding}: {}", atomos_error::said(&error)));
        assert_eq!(decoded.value, value, "{encoding}");
        for form in [Form::Deterministic, Form::Ctap2Canonical] {
            let tagged = matches!(value, Value::Tag(..));
            let departure = decoded.forms.departure(form);
            if form == Form::Ctap2Canonical && tagged {
                assert_eq!(
                    departure.map(|error| error.fault),
                    Some(not_in(form, Departure::Tag))
                );
            } else if preferred {
                assert_eq!(departure, None, "{encoding}");
                assert_eq!(write(&value, form), Ok(input.clone()), "{encoding}");
            } else {
                assert_eq!(
                    departure,
                    Some(Error::new(0, not_in(form, Departure::LongerFloat))),
                    "{encoding}"
                );
            }
        }
    }
}

/// Appendix A's examples of indefinite length are each refused at their
/// first indefinite head -- a string's, an array's or a map's, outermost or
/// inside a definite array.
///
/// Verifies: REQ-CBOR-3. Technique: partition. Oracle: specification.
#[test]
fn every_indefinite_example_of_appendix_a_is_refused_at_its_first_indefinite_head() {
    for (encoding, at) in [
        ("5f42010243030405ff", 0),
        ("7f657374726561646d696e67ff", 0),
        ("9fff", 0),
        ("9f018202039f0405ffff", 0),
        ("9f01820203820405ff", 0),
        ("83018202039f0405ff", 5),
        ("83019f0203ff820405", 2),
        (
            "9f0102030405060708090a0b0c0d0e0f101112131415161718181819ff",
            0,
        ),
        ("bf61610161629f0203ffff", 0),
        ("826161bf61626163ff", 3),
        ("bf6346756ef563416d7421ff", 0),
    ] {
        assert_eq!(
            read(&bytes(encoding), &ADMIT_ALL),
            Err(Error::new(at, Fault::IndefiniteLength)),
            "{encoding}"
        );
    }
}

/// Every example of appendix F.1 is refused: where the input ends, in a
/// head or before what a head says follows, as cut short at its end; every
/// indefinite length at its head; and each of the five subkinds of syntax
/// error with the fault of its own, at the byte that breaks it.
///
/// Verifies: REQ-CBOR-2, REQ-CBOR-3. Technique: partition. Oracle: specification.
#[test]
fn every_example_of_appendix_f_is_refused_with_its_kind_at_its_byte() {
    let mut cases: Vec<(&str, usize, Fault)> = Vec::new();
    // End of input in a head.
    for encoding in [
        "18",
        "19",
        "1a",
        "1b",
        "1901",
        "1a0102",
        "1b01020304050607",
        "38",
        "58",
        "78",
        "98",
        "9a01ff00",
        "b8",
        "d8",
        "f8",
        "f900",
        "fa0000",
        "fb000000",
    ] {
        cases.push((encoding, encoding.len() / 2, Fault::CutShort));
    }
    // Definite-length strings with short data, maps and arrays not closed
    // with enough items, and a tag not followed by its content.
    for encoding in [
        "41",
        "61",
        "5affffffff00",
        "5bffffffffffffffff010203",
        "7affffffff00",
        "7b7fffffffffffffff010203",
        "81",
        "818181818181818181",
        "8200",
        "a1",
        "a20102",
        "a100",
        "a2000000",
        "c0",
    ] {
        cases.push((encoding, encoding.len() / 2, Fault::CutShort));
    }
    // Indefinite-length strings, arrays and maps not closed by a break,
    // and indefinite strings' chunks of the wrong kind (subkind 3): an
    // indefinite length, refused before anything else is read of it.
    for encoding in [
        "5f4100",
        "7f6100",
        "9f",
        "9f0102",
        "bf",
        "bf01020102",
        "9f8000",
        "9f9f9f9f9fffffffff",
        "9f819f819f9fffffff",
        "5f00ff",
        "5f21ff",
        "5f6100ff",
        "5f80ff",
        "5fa0ff",
        "5fc000ff",
        "5fe0ff",
        "7f4100ff",
        "5f5f4100ffff",
        "7f7f6100ffff",
        "9f81ff",
        "9f829f819f9fffffffff",
        "bf00ff",
        "bf000000ff",
    ] {
        cases.push((encoding, 0, Fault::IndefiniteLength));
    }
    cases.push(("819f", 1, Fault::IndefiniteLength));
    // Subkind 1: reserved additional information.
    for encoding in [
        "1c", "1d", "1e", "3c", "3d", "3e", "5c", "5d", "5e", "7c", "7d", "7e", "9c", "9d", "9e",
        "bc", "bd", "be", "dc", "dd", "de", "fc", "fd", "fe",
    ] {
        cases.push((encoding, 0, Fault::ReservedAdditionalInformation));
    }
    // Subkind 2: reserved two-byte encodings of simple values.
    for encoding in ["f800", "f801", "f818", "f81f"] {
        cases.push((encoding, 0, Fault::SimpleValueInTwoBytes));
    }
    // Subkind 4: a break on its own, and in a definite array, map or tag.
    for (encoding, at) in [
        ("ff", 0),
        ("81ff", 1),
        ("8200ff", 2),
        ("a1ff", 1),
        ("a1ff00", 1),
        ("a100ff", 2),
        ("a20000ff", 3),
        ("c0ff", 1),
    ] {
        cases.push((encoding, at, Fault::StrayBreak));
    }
    // Subkind 5: major types 0, 1 and 6 with additional information 31.
    for encoding in ["1f", "3f", "df"] {
        cases.push((encoding, 0, Fault::IndefiniteIntegerOrTag));
    }
    for (encoding, at, fault) in cases {
        assert_eq!(
            read(&bytes(encoding), &ADMIT_ALL),
            Err(Error::new(at, fault)),
            "{encoding}"
        );
    }
}

/// Bytes after an item are refused where the input is to be the item
/// alone (appendix F, "too much data"), and are the caller's where it asks
/// for the first item.
///
/// Verifies: REQ-CBOR-2, REQ-CBOR-10. Technique: partition. Oracle: specification.
#[test]
fn bytes_after_the_item_are_refused_or_left_to_the_caller() {
    let input = bytes("8301020304");
    assert_eq!(
        read(&input, &ADMIT_ALL),
        Err(Error::new(4, Fault::TrailingBytes))
    );
    let (decoded, end) = read_first(&input, &ADMIT_ALL).expect("an array first");
    assert_eq!(
        decoded.value,
        array(vec![integer(1), integer(2), integer(3)])
    );
    assert_eq!(end, 4);
}

/// Section 4.2.1's keys, in the order it lists them, are the order of the
/// deterministic form; CTAP2's puts `[-1]`, the shorter encoding, before
/// `[100]`, and is in neither section 4.2.1's nor section 4.2.3's order:
/// it compares the major type before the length.
///
/// Verifies: REQ-CBOR-8. Technique: partition. Oracle: specification.
#[test]
fn section_4_2_1_s_keys_are_the_deterministic_order_and_ctap2_s_differs_for_arrays() {
    let keys = [
        integer(10),
        integer(100),
        integer(-1),
        text("z"),
        text("aa"),
        array(vec![integer(100)]),
        array(vec![integer(-1)]),
        Value::Bool(false),
    ];
    let value = map(keys.iter().cloned().map(|key| (key, Value::Null)).collect());
    // Each key as section 4.2.1 writes it, each followed by its null.
    let deterministic = bytes("a8 0af6 1864f6 20f6 617af6 626161f6 811864f6 8120f6 f4f6");
    assert_eq!(
        write(&value, Form::Deterministic),
        Ok(deterministic.clone())
    );
    let ctap2 = bytes("a8 0af6 1864f6 20f6 617af6 626161f6 8120f6 811864f6 f4f6");
    assert_eq!(write(&value, Form::Ctap2Canonical), Ok(ctap2));
    // Section 4.2.3's length-first order puts -1 before 100 and false
    // before "z"; CTAP2's form refuses that order.
    let length_first = bytes("a8 0af6 20f6 f4f6 1864f6 617af6 8120f6 626161f6 811864f6");
    let required = Admission {
        form: Some(Form::Ctap2Canonical),
        ..ADMIT_ALL
    };
    assert_eq!(
        read(&length_first, &required).map(|decoded| decoded.value),
        Err(Error::new(
            7,
            not_in(Form::Ctap2Canonical, Departure::KeyOutOfOrder)
        ))
    );
    let decoded = read(&deterministic, &ADMIT_ALL).expect("section 4.2.1's keys");
    assert_eq!(decoded.value, value);
    assert_eq!(
        decoded.forms.departure(Form::Ctap2Canonical),
        Some(Error::new(
            19,
            not_in(Form::Ctap2Canonical, Departure::KeyOutOfOrder)
        ))
    );
}
