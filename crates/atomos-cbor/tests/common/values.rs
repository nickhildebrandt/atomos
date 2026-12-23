// SPDX-License-Identifier: Apache-2.0

//! Values generated for the property tests: every kind of value, the
//! arguments at each of the head's widths and either side of each
//! boundary, floats of every width, and arrays, maps and tags nested.

use atomos_cbor::{Float, Integer, Map, Simple, Value};
use proptest::prelude::{Just, Strategy, any, prop_oneof};
use proptest::{collection, sample};

use super::TAGS;

/// Which kinds a generated value may hold beyond integers, strings,
/// arrays, maps, `false`, `true` and `null`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Kinds {
    /// Tags, of the numbers of [`TAGS`] but those given.
    pub(crate) tags: bool,
    /// Tag numbers left out.
    pub(crate) tags_left_out: &'static [u64],
    /// Floating-point values.
    pub(crate) floats: bool,
    /// `undefined` and simple values without a meaning of their own.
    pub(crate) simple: bool,
}

/// Every kind.
pub(crate) const EVERY_KIND: Kinds = Kinds {
    tags: true,
    tags_left_out: &[],
    floats: true,
    simple: true,
};

/// Every kind but tags, which CTAP2's form has none of.
pub(crate) const UNTAGGED: Kinds = Kinds {
    tags: false,
    tags_left_out: &[],
    floats: true,
    simple: true,
};

/// The arguments either side of each boundary of a head's widths (RFC 8949
/// section 3).
const BOUNDARIES: &[u64] = &[
    0,
    23,
    24,
    0xff,
    0x100,
    0xffff,
    0x1_0000,
    0xffff_ffff,
    0x1_0000_0000,
    u64::MAX,
];

/// Floats at the boundaries of the widths: each width's largest and
/// smallest, a value one width short of the next, infinities, zeros and
/// NaNs with payloads of each width.
const FLOATS: &[u64] = &[
    0x0000_0000_0000_0000,
    0x8000_0000_0000_0000,
    0x3ff8_0000_0000_0000,
    0x40ef_fc00_0000_0000,
    0x40ef_fe00_0000_0000,
    0x3e70_0000_0000_0000,
    0x3e60_0000_0000_0000,
    0x47ef_ffff_e000_0000,
    0x36a0_0000_0000_0000,
    0x3690_0000_0000_0000,
    0x3ff1_9999_9999_999a,
    0x7ff0_0000_0000_0000,
    0xfff0_0000_0000_0000,
    0x7ff8_0000_0000_0000,
    0x7ff4_0000_0000_0000,
    0x7ff8_0000_2000_0000,
    0x7ff8_0000_0000_0001,
    0x0000_0000_0000_0001,
];

/// An integer of any argument and either sign, the boundaries most often.
fn integer() -> impl Strategy<Value = Value> {
    let argument = prop_oneof![sample::select(BOUNDARIES), any::<u64>()];
    (argument, any::<bool>()).prop_map(|(argument, negative)| {
        let value = i128::from(argument);
        let value = if negative { -1 - value } else { value };
        Value::Integer(Integer::new(value).expect("an integer CBOR holds"))
    })
}

/// A floating-point value of any width.
fn float() -> impl Strategy<Value = Value> {
    prop_oneof![
        sample::select(FLOATS).prop_map(f64::from_bits),
        any::<f32>().prop_map(f64::from),
        any::<u64>().prop_map(f64::from_bits),
    ]
    .prop_map(|value| Value::Float(Float::new(value)))
}

/// A value with no item inside it, of the kinds `kinds` allows.
fn leaf(kinds: Kinds) -> impl Strategy<Value = Value> {
    let mut leaves = vec![
        integer().boxed(),
        collection::vec(any::<u8>(), 0..40)
            .prop_map(Value::Bytes)
            .boxed(),
        ".{0,12}".prop_map(Value::Text).boxed(),
        any::<bool>().prop_map(Value::Bool).boxed(),
        Just(Value::Null).boxed(),
    ];
    if kinds.floats {
        leaves.push(float().boxed());
    }
    if kinds.simple {
        leaves.push(Just(Value::Undefined).boxed());
        leaves.push(
            any::<u8>()
                .prop_filter_map("a simple value of no meaning of its own", Simple::new)
                .prop_map(Value::Simple)
                .boxed(),
        );
    }
    proptest::strategy::Union::new(leaves)
}

/// A value of the kinds `kinds` allows, arrays, maps and tags nested up to
/// four deep.
pub(crate) fn value(kinds: Kinds) -> impl Strategy<Value = Value> {
    let numbers: Vec<u64> = TAGS
        .iter()
        .copied()
        .filter(|number| !kinds.tags_left_out.contains(number))
        .collect();
    leaf(kinds).prop_recursive(4, 48, 6, move |inner| {
        let mut nested = vec![
            collection::vec(inner.clone(), 0..6)
                .prop_map(Value::Array)
                .boxed(),
            collection::vec((inner.clone(), inner.clone()), 0..6)
                .prop_map(|pairs| {
                    let mut map = Map::new();
                    for (key, value) in pairs {
                        map.insert(key, value);
                    }
                    Value::Map(map)
                })
                .boxed(),
        ];
        if kinds.tags {
            nested.push(
                (sample::select(numbers.clone()), inner)
                    .prop_map(|(number, content)| Value::Tag(number, Box::new(content)))
                    .boxed(),
            );
        }
        proptest::strategy::Union::new(nested)
    })
}
