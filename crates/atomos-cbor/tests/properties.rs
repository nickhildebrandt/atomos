// SPDX-License-Identifier: Apache-2.0

//! Properties of every value and every input: a value written in either
//! form reads back as itself and in that form; any serialisation of a value
//! reads as the value, and is in a form exactly when the form writes the
//! value as the same bytes; the first item of a longer input ends where its
//! writing ends; any bytes are read or refused within the input; a writing
//! is one allocation of its length; and the order values are kept in
//! agrees with their equality.

mod common;

use atomos_cbor::{Admission, Form, Value, read, read_first, write};
use proptest::collection;
use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest};

use common::values::{EVERY_KIND, UNTAGGED, value};
use common::{ADMIT_ALL, bytes, variant};

/// [`ADMIT_ALL`], requiring `form`.
const fn requiring(form: Form) -> Admission<'static> {
    Admission {
        form: Some(form),
        ..ADMIT_ALL
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// A value written in the deterministic form, or untagged in CTAP2's,
    /// reads as the same value, in that form where the reader requires it.
    ///
    /// Verifies: REQ-CBOR-8, REQ-CBOR-9. Technique: property. Oracle: relation.
    #[test]
    fn a_value_written_in_a_form_reads_back_as_itself_in_that_form(
        tagged in value(EVERY_KIND),
        untagged in value(UNTAGGED),
    ) {
        let deterministic = write(&tagged, Form::Deterministic).expect("every value has a deterministic writing");
        let decoded = read(&deterministic, &requiring(Form::Deterministic)).expect("read in its form");
        prop_assert_eq!(decoded.value, tagged);
        let ctap2 = write(&untagged, Form::Ctap2Canonical).expect("an untagged value has a CTAP2 writing");
        let decoded = read(&ctap2, &requiring(Form::Ctap2Canonical)).expect("read in its form");
        prop_assert_eq!(decoded.value, untagged);
    }

    /// Any serialisation of a value -- arguments and floats in any width
    /// that holds them, a map's pairs in any order -- reads as the value;
    /// it is in a form exactly when that form writes the value as the same
    /// bytes, and where it is not, the reader that requires the form
    /// refuses it with the departure the reader that does not reports.
    ///
    /// Verifies: REQ-CBOR-1, REQ-CBOR-7, REQ-CBOR-9. Technique: property, metamorphic. Oracle: relation.
    #[test]
    fn any_serialisation_reads_as_its_value_and_is_in_a_form_exactly_when_written_so(
        value in value(EVERY_KIND),
        choices in collection::vec(any::<u8>(), 1..64),
    ) {
        let input = variant::encoded(&value, &choices);
        let decoded = read(&input, &ADMIT_ALL).expect("a serialisation of a value");
        prop_assert_eq!(&decoded.value, &value);
        for form in [Form::Deterministic, Form::Ctap2Canonical] {
            let departure = decoded.forms.departure(form);
            let written = write(&value, form);
            prop_assert_eq!(departure.is_none(), written.as_ref() == Ok(&input), "{}", form);
            prop_assert_eq!(
                read(&input, &requiring(form)),
                departure.map_or_else(|| Ok(decoded.clone()), Err)
            );
        }
    }

    /// The first item of an input that goes on is the value written first,
    /// and ends where its writing ends, whatever follows.
    ///
    /// Verifies: REQ-CBOR-10. Technique: property. Oracle: relation.
    #[test]
    fn the_first_item_of_a_longer_input_ends_where_its_writing_ends(
        value in value(EVERY_KIND),
        after in collection::vec(any::<u8>(), 0..16),
    ) {
        let mut input = write(&value, Form::Deterministic).expect("a deterministic writing");
        let end = input.len();
        input.extend(after);
        let (decoded, read_to) = read_first(&input, &ADMIT_ALL).expect("the first item");
        prop_assert_eq!(decoded.value, value);
        prop_assert_eq!(read_to, end);
    }

    /// Any bytes are read or refused, never with a panic; a refusal is at a
    /// byte inside the input or at its end, and what is read is written
    /// again in the deterministic form as no more bytes than were read.
    ///
    /// Verifies: REQ-CBOR-2, REQ-CBOR-4. Technique: property. Oracle: invariant.
    #[test]
    fn any_bytes_are_read_or_refused_within_the_input(
        input in collection::vec(any::<u8>(), 0..64),
    ) {
        match read(&input, &ADMIT_ALL) {
            Ok(decoded) => {
                let written = write(&decoded.value, Form::Deterministic).expect("a deterministic writing");
                prop_assert!(written.len() <= input.len());
            }
            Err(error) => prop_assert!(error.at <= input.len()),
        }
    }

    /// A writing is made in one allocation of its exact length, in either
    /// form: no smaller vector it grew out of was left behind in freed
    /// memory with the bytes written so far.
    ///
    /// Verifies: REQ-CBOR-12. Technique: property. Oracle: invariant.
    #[test]
    fn a_writing_is_made_in_one_allocation_of_its_length(
        tagged in value(EVERY_KIND),
        untagged in value(UNTAGGED),
    ) {
        let deterministic = write(&tagged, Form::Deterministic).expect("every value has a deterministic writing");
        prop_assert_eq!(deterministic.capacity(), deterministic.len());
        let ctap2 = write(&untagged, Form::Ctap2Canonical).expect("an untagged value has a CTAP2 writing");
        prop_assert_eq!(ctap2.capacity(), ctap2.len());
    }

    /// The order values are kept in agrees with their equality, so that a
    /// map holds each key once: two values are equal exactly when neither
    /// comes before the other.
    ///
    /// Verifies: REQ-CBOR-5. Technique: property. Oracle: invariant.
    #[test]
    fn the_order_of_values_agrees_with_their_equality(
        left in value(EVERY_KIND),
        right in value(EVERY_KIND),
    ) {
        prop_assert_eq!(left == right, left.cmp(&right) == std::cmp::Ordering::Equal);
        prop_assert_eq!(left.cmp(&right), right.cmp(&left).reverse());
        prop_assert_eq!(left.cmp(&left.clone()), std::cmp::Ordering::Equal);
    }

    /// Each form's order of keys is a total order of their encodings: one
    /// key before another exactly when the other is after it, and equal
    /// only to itself.
    ///
    /// Verifies: REQ-CBOR-8. Technique: property. Oracle: invariant.
    #[test]
    fn each_form_orders_keys_totally(
        left in value(UNTAGGED),
        right in value(UNTAGGED),
    ) {
        for form in [Form::Deterministic, Form::Ctap2Canonical] {
            let left = write(&left, form).expect("a writing");
            let right = write(&right, form).expect("a writing");
            prop_assert_eq!(
                form.compare_keys(&left, &right),
                form.compare_keys(&right, &left).reverse()
            );
            prop_assert_eq!(
                form.compare_keys(&left, &right) == std::cmp::Ordering::Equal,
                left == right
            );
        }
    }
}

/// A NaN written in any width keeps its payload: a signalling NaN of a
/// single, written and read, is the same NaN, and not quieted.
///
/// Verifies: REQ-CBOR-1. Technique: boundary. Oracle: specification.
#[test]
fn a_signalling_nan_keeps_its_payload_through_a_writing_and_a_reading() {
    let signalling = f64::from_bits(0x7ff4_0000_2000_0000);
    let written = write(&Value::from(signalling), Form::Deterministic).expect("a writing");
    assert_eq!(written, bytes("fa7fa00001"));
    let read_back = read(&written, &ADMIT_ALL).expect("a float");
    let Value::Float(float) = read_back.value else {
        panic!("a float")
    };
    assert_eq!(float.value().to_bits(), 0x7ff4_0000_2000_0000);
}
