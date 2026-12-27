// SPDX-License-Identifier: Apache-2.0

//! What holds for any value and any template, not only the ones written
//! down: equal values hash alike and order as equal, a float prints as the
//! shortest text that reads back as it, and no template -- however broken --
//! makes the engine panic or run past its fuel.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

use atomos_jinja::{Environment, ErrorKind, Value};
use proptest::prelude::*;

fn hash(value: &Value) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

/// A number of any kind the engine holds.
fn number() -> impl Strategy<Value = Value> {
    prop_oneof![
        any::<bool>().prop_map(Value::from),
        any::<i64>().prop_map(Value::from),
        any::<u64>().prop_map(Value::from),
        any::<i128>().prop_map(Value::from),
        any::<u128>().prop_map(Value::from),
        any::<f64>().prop_map(Value::from),
        // Whole floats, which equal integers.
        (-1_000_000i32..1_000_000).prop_map(|n| Value::from(f64::from(n))),
        (-1_000_000i32..1_000_000).prop_map(Value::from),
    ]
}

fn value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        number(),
        "[a-c]{0,3}".prop_map(Value::from),
        Just(Value::from(())),
    ];
    leaf.prop_recursive(3, 16, 4, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(Value::from),
            prop::collection::vec(("[a-c]{1,2}", inner), 0..3).prop_map(|pairs| {
                pairs
                    .into_iter()
                    .map(|(key, value)| (Value::from(key), value))
                    .collect::<Value>()
            }),
        ]
    })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn equal_values_hash_alike(left in value(), right in value()) {
        if left == right {
            prop_assert_eq!(hash(&left), hash(&right), "{:?} == {:?}", left, right);
        }
    }

    #[test]
    fn equal_numbers_of_any_kind_hash_alike(left in number(), right in number()) {
        if left == right {
            prop_assert_eq!(hash(&left), hash(&right), "{:?} == {:?}", left, right);
        }
    }

    #[test]
    fn the_order_is_total_and_agrees_with_equality(a in value(), b in value(), c in value()) {
        use std::cmp::Ordering;
        prop_assert_eq!(a.cmp(&b) == Ordering::Equal, a == b);
        prop_assert_eq!(a.cmp(&b), b.cmp(&a).reverse());
        if a <= b && b <= c {
            prop_assert!(a <= c, "{:?} <= {:?} <= {:?}", a, b, c);
        }
    }

    #[test]
    fn a_float_prints_as_the_shortest_text_that_reads_back(x in any::<f64>().prop_filter("finite", |x| x.is_finite())) {
        let text = render_pairs("{{ x }}", &[("x", Value::from(x))]).unwrap_or_default();
        let read: f64 = text
            .parse()
            .unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)));
        prop_assert_eq!(read.to_bits(), x.to_bits(), "{} printed {}", x, text);
        // As few significant digits as Rust's shortest form, which is the
        // same shortest form Python's repr writes.
        let digits = |text: &str| {
            let mantissa = text.split(['e', 'E']).next().unwrap_or_default();
            mantissa.trim_start_matches('-').chars().filter(char::is_ascii_digit)
                .collect::<String>().trim_start_matches('0').trim_end_matches('0').len()
        };
        let shortest = format!("{x:e}");
        prop_assert_eq!(digits(&text).max(1), digits(&shortest).max(1), "{} printed {}", x, text);
    }

    #[test]
    fn integers_print_as_rust_writes_them(n in any::<i128>(), m in any::<u64>()) {
        prop_assert_eq!(render_pairs("{{ n }}", &[("n", Value::from(n))]).ok(), Some(n.to_string()));
        prop_assert_eq!(render_pairs("{{ '%d|%x|%o'|format(m, m, m) }}", &[("m", Value::from(m))]).ok(),
            Some(format!("{m}|{m:x}|{m:o}")));
    }

    #[test]
    fn ascii_titles_as_any_other_text_does(text in "[\\x00-\\x7f]{0,40}") {
        // A word of other text after it sends the whole through the walk
        // by characters, which the ASCII walk by bytes must agree with.
        let ascii = render_pairs("{{ s|title }}", &[("s", Value::from(text.as_str()))]);
        let mixed = render_pairs("{{ (s ~ ' \u{e9}')|title }}", &[("s", Value::from(text.as_str()))]);
        prop_assert_eq!(ascii.map(|titled| titled + " \u{c9}").ok(), mixed.ok(), "{:?}", text);
    }

    #[test]
    fn trim_takes_away_any_of_its_characters_from_both_ends(
        text in "[ab\\u{e9}\\u{1f600} ]{0,12}",
        chars in "[a\\u{e9}\\u{1f600}0-9]{0,12}",
    ) {
        // Few characters and many, past ASCII and past the first plane: as
        // Python's `str.strip(chars)`.
        let expected = text.trim_matches(|c| chars.contains(c));
        let rendered = render_pairs(
            "{{ s|trim(c) }}",
            &[("s", Value::from(text.as_str())), ("c", Value::from(chars.as_str()))],
        );
        let rendered = rendered.ok();
        prop_assert_eq!(rendered.as_deref(), Some(expected), "{:?} {:?}", text, chars);
    }

    #[test]
    fn text_is_url_quoted_a_byte_at_a_time(text in "\\PC{0,24}") {
        let quoted: String = text
            .bytes()
            .map(|byte| {
                if byte.is_ascii_alphanumeric() || b"_.-~/".contains(&byte) {
                    char::from(byte).to_string()
                } else {
                    format!("%{byte:02X}")
                }
            })
            .collect();
        let rendered = render_pairs("{{ s|urlencode }}", &[("s", Value::from(text.as_str()))]);
        prop_assert_eq!(rendered.ok(), Some(quoted), "{:?}", text);
    }

    #[test]
    fn no_template_makes_the_engine_panic(source in template_soup()) {
        let mut environment = Environment::new();
        environment.set_fuel(100_000);
        // An answer or a refusal the template causes, whichever: never a
        // panic, which proptest would catch and shrink, never the engine's
        // own defect -- one part breaking another's rule, which no template
        // can cause -- and never a wait past the fuel.
        let answer = environment.template_from_named_str("soup", &source).and_then(|template| {
            let mut out = Vec::new();
            template.render_to_write(Value::from(()), &mut out)
        });
        if let Err(error) = answer {
            prop_assert_ne!(error.kind(), ErrorKind::Defect, "{}", atomos_error::said(&error));
        }
    }
}

/// Templates from the language's own pieces, stuck together at random: most
/// are not templates, and that is the point.
fn template_soup() -> impl Strategy<Value = String> {
    let piece = prop_oneof![
        Just("{{ "),
        Just(" }}"),
        Just("{% "),
        Just(" %}"),
        Just("{# "),
        Just(" #}"),
        Just("if "),
        Just("endif"),
        Just("for x in "),
        Just("endfor"),
        Just("set y = "),
        Just("else"),
        Just("elif "),
        Just("with "),
        Just("endwith"),
        Just("filter upper"),
        Just("endfilter"),
        Just("raw"),
        Just("endraw"),
        Just("recursive"),
        Just("loop"),
        Just("x"),
        Just("y"),
        Just("1"),
        Just("-2"),
        Just("3.5"),
        Just("'a'"),
        Just("\"b\""),
        Just("[1, 2]"),
        Just("{'k': 1}"),
        Just("range(3)"),
        Just("none"),
        Just("true"),
        Just(" + "),
        Just(" - "),
        Just(" * "),
        Just(" / "),
        Just(" // "),
        Just(" % "),
        Just(" ** "),
        Just(" ~ "),
        Just(" == "),
        Just(" < "),
        Just(" and "),
        Just(" or "),
        Just("not "),
        Just(" in "),
        Just(" is "),
        Just("defined"),
        Just("|"),
        Just("upper"),
        Just("join(', ')"),
        Just("default(0)"),
        Just("length"),
        Just("("),
        Just(")"),
        Just("["),
        Just("]"),
        Just(","),
        Just("."),
        Just(":"),
        Just("="),
        Just("\n"),
        Just("text "),
        Just("-"),
        Just("+"),
        Just("*"),
        Just("**"),
    ];
    prop::collection::vec(piece, 0..24).prop_map(|pieces| pieces.concat())
}

fn render_pairs(template: &str, pairs: &[(&str, Value)]) -> Result<String, atomos_jinja::Error> {
    let environment = Environment::new();
    let template = environment.template_from_named_str("property", template)?;
    let context: Value = pairs
        .iter()
        .map(|(name, value)| (Value::from(*name), value.clone()))
        .collect();
    let mut out = Vec::new();
    template.render_to_write(context, &mut out)?;
    Ok(String::from_utf8_lossy(&out).into_owned())
}
