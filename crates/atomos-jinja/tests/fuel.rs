// SPDX-License-Identifier: Apache-2.0

//! What a render's fuel buys: every built-in that walks text, a list or a
//! table pays for the work it does on them, so that the default fuel ends
//! any render within about a second (decision 0030, "The work is bounded,
//! always"; measurement 0419).
//!
//! What each pays is held exactly here: the least fuel a render needs,
//! found by rendering it with less and less, over text of each length, less
//! what it needs with no text at all. The measurement at the end loops each
//! built-in over its worst input until the default fuel runs out, and says
//! how long that took: the fuel wall.

use std::time::Instant;

use atomos_jinja::{Environment, ErrorKind, Value};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;
use proptest::prelude::*;

/// The least fuel `template` renders with, `s` set to `text`: the smallest
/// amount a render does not run out of, found by halving.
fn needed(template: &str, text: &str) -> u64 {
    let renders = |fuel: u64| {
        let mut environment = Environment::new();
        environment.set_fuel(fuel);
        let compiled = environment
            .template_from_named_str("fuel", template)
            .unwrap_or_else(|error| panic!("{template}: {}", atomos_error::said(&error)));
        match compiled.render_to_write(
            Value::from_iter([("s", Value::from(text))]),
            &mut std::io::sink(),
        ) {
            Ok(()) => true,
            Err(error) if error.kind() == ErrorKind::OutOfFuel => false,
            Err(error) => panic!("{template}: {}", atomos_error::said(&error)),
        }
    };
    let (mut low, mut high) = (0_u64, 1_u64 << 32);
    assert!(renders(high), "{template} needs more than {high}");
    while high - low > 1 {
        let middle = low + (high - low) / 2;
        if renders(middle) {
            high = middle;
        } else {
            low = middle;
        }
    }
    high
}

/// What `template` pays for `text` beyond what it needs for a text of one
/// byte, whose own price every walk pays alike: a fuel for what is short of
/// its rate.
fn paid_for(template: &str, text: &str) -> u64 {
    needed(template, text) - needed(template, "a")
}

/// What `template`'s walk pays for `text`: what it pays for the text less
/// what `reference` -- a filter that makes the same of it at the rate of a
/// copy, a call as much and handed the same text -- pays.
fn walked(template: &str, reference: &str, text: &str) -> u64 {
    paid_for(template, text) - paid_for(reference, text)
}

/// What a filter that makes text of what it reads is held against: `safe`,
/// which makes the text again and reads nothing of it.
const MAKES_TEXT: &str = "{{ s|safe|length }}";

/// What a filter that makes a number, a truth or a list of what it reads is
/// held against: the test `string`, handed the text and reading none of it.
const MAKES_A_NUMBER: &str = "{{ s is string }}";

/// The lengths each price is held at: one byte, a fuel's worth either side
/// of each rate, and far past them.
const LENGTHS: [usize; 8] = [1, 2, 3, 4, 5, 63, 64, 1000];

/// The fuel `bytes` pay at `bytes_per_fuel` -- a fuel for each, and one for
/// what is left -- beyond what one byte pays.
fn price(bytes: usize, bytes_per_fuel: usize) -> u64 {
    u64::try_from(bytes.div_ceil(bytes_per_fuel) - 1).expect("a small price")
}

/// Verifies: REQ-TEMPLATE-10. A filter that reads text a character at a time pays a fuel
/// for each four bytes, and one for what is left. Technique: boundary
/// values of the length around the rate. Oracle: the rate table (decision
/// 0030 as amended 2026-12-26).
#[test]
fn a_filter_that_reads_each_character_pays_a_fuel_for_every_four_bytes() {
    for length in LENGTHS {
        let text = "a".repeat(length);
        for (template, reference) in [
            ("{{ s|wordcount }}", MAKES_A_NUMBER),
            ("{{ s|int }}", MAKES_A_NUMBER),
            ("{{ s|float }}", MAKES_A_NUMBER),
            ("{{ s|split|length }}", MAKES_A_NUMBER),
            ("{{ s|lines|length }}", MAKES_A_NUMBER),
            ("{{ s is lower }}", MAKES_A_NUMBER),
            ("{{ s|trim|length }}", MAKES_TEXT),
            ("{{ s|center(1)|length }}", MAKES_TEXT),
            ("{{ s|reverse|length }}", MAKES_TEXT),
            ("{{ s|escape|length }}", MAKES_TEXT),
            // A width counted, held against the same field with none.
            (
                "{{ '%9s'|format(s)|length }}",
                "{{ '%s'|format(s)|length }}",
            ),
            // Text in a list written as `repr()` writes it, and the key a
            // sort lowers it to, each held against what makes as much
            // text, or the same sort, and reads none of it.
            ("{{ [s]|string|length }}", "{{ (s ~ 'abcd')|length }}"),
            (
                "{{ [s]|sort|length }}",
                "{{ [s]|sort(case_sensitive=true)|length }}",
            ),
            // Text sliced, held against an operator that makes as much.
            ("{{ s[::1]|length }}", "{{ (s ~ '')|length }}"),
            // A format with no field, every byte looked at for a `%`.
            ("{{ s|format|length }}", MAKES_TEXT),
            // Held against a filter handed as much text: `default`, which
            // gives back the text it is handed.
            (
                "{{ s|replace('b', 'c')|length }}",
                "{{ s|default('b', 'c')|length }}",
            ),
        ] {
            assert_eq!(
                walked(template, reference, &text),
                price(length, 4),
                "{template} over {length} bytes"
            );
        }
        // `indent` reads the text twice: once to count its lines, so that
        // what it adds is paid for before it is made, and once to lay them.
        assert_eq!(
            walked("{{ s|indent|length }}", MAKES_TEXT, &text),
            2 * price(length, 4),
            "indent over {length} bytes"
        );
    }
}

/// Verifies: REQ-TEMPLATE-10. A filter that reads text as markup, lays it
/// into lines, maps it to another case or escapes a byte into several pays
/// a fuel for each two bytes, and one for what is left. Technique: boundary values. Oracle: the rate
/// table.
#[test]
fn a_filter_that_transforms_text_pays_a_fuel_for_every_two_bytes() {
    for length in LENGTHS {
        let text = "a".repeat(length);
        for template in [
            "{{ s|striptags|length }}",
            "{{ s|wordwrap(2000)|length }}",
            "{{ s|upper|length }}",
            "{{ s|lower|length }}",
            "{{ s|title|length }}",
            "{{ s|capitalize|length }}",
            "{{ s|urlencode|length }}",
        ] {
            assert_eq!(
                walked(template, MAKES_TEXT, &text),
                price(length, 2),
                "{template} over {length} bytes"
            );
        }
        // Text written as JSON, held against a filter that makes the text
        // again: what JSON makes is two bytes longer, its quotes, which
        // pay a copy's fuel where they cross a multiple of 64 bytes.
        let quotes = u64::try_from((length + 2) / 64 - length / 64).expect("a small price");
        assert_eq!(
            walked("{% set n = s|tojson %}", "{% set n = s|safe %}", &text),
            price(length, 2) + quotes,
            "tojson over {length} bytes"
        );
        // The characters `trim` takes away, set apart, held against a
        // filter handed as much text and making as little.
        assert_eq!(
            walked(
                "{{ 'a'|trim(s)|length }}",
                "{{ 'a'|default(s)|length }}",
                &text
            ),
            price(length, 2),
            "trim's characters over {length} bytes"
        );
    }
}

/// Verifies: REQ-TEMPLATE-10. A render that runs out of fuel while a value
/// is written out -- a float that cannot pay for its digits, inside a
/// filter or a test as well as printed -- ends as out of fuel, never in a
/// panic or with half an answer. Technique: boundary values -- every fuel
/// from none to what the render needs. Oracle: the render's own end.
#[test]
fn a_render_that_runs_out_while_writing_a_value_ends_as_out_of_fuel() {
    for template in [
        "{{ 1.5 }}",
        "{{ 1.5|format }}",
        "{{ [1.5]|format }}",
        "{{ '%s'|format(1.5) }}",
        "{{ [1.5]|string }}",
        "{{ [1.5]|join }}",
        "{{ {'a': 1.5}|tojson }}",
        "{{ [1.5]|unique|list }}",
    ] {
        let enough = needed(template, "");
        for fuel in 0..=enough {
            let mut environment = Environment::new();
            environment.set_fuel(fuel);
            let compiled = environment
                .template_from_named_str("fuel", template)
                .unwrap_or_else(|error| panic!("{template}: {}", atomos_error::said(&error)));
            let mut out = Vec::new();
            match compiled.render_to_write(Value::from(()), &mut out) {
                Ok(()) => assert_eq!(fuel, enough, "{template} rendered with {fuel}"),
                Err(error) => assert_eq!(
                    error.kind(),
                    ErrorKind::OutOfFuel,
                    "{template} with {fuel}: {}",
                    atomos_error::said(&error)
                ),
            }
        }
    }
}

/// Verifies: REQ-TEMPLATE-10. Looking for text in text pays a fuel for each sixteen bytes
/// looked through, and one for what is left. Technique: boundary values.
/// Oracle: the rate table.
#[test]
fn text_looked_for_in_text_pays_a_fuel_for_every_sixteen_bytes() {
    for length in LENGTHS {
        let text = "a".repeat(length);
        assert_eq!(
            paid_for("{{ 'b' in s }}", &text),
            price(length, 16),
            "over {length} bytes"
        );
    }
}

/// Verifies: REQ-TEMPLATE-10. A float written out pays eight fuel, as Python's `repr`
/// works it out. Technique: equivalence partition -- a list of floats
/// against a list of integers that print as long. Oracle: the rate table.
#[test]
fn a_float_written_out_pays_eight_fuel() {
    for count in [1_usize, 2, 10] {
        let floats = format!("{{{{ ([1.0] * {count})|string|length }}}}");
        let integers = format!("{{{{ ([100] * {count})|string|length }}}}");
        assert_eq!(
            needed(&floats, "") - needed(&integers, ""),
            8 * u64::try_from(count).expect("a small count"),
            "{count} floats"
        );
    }
}

/// Verifies: REQ-TEMPLATE-10. A filter applied pays for its instruction and
/// for its call: two fuel, beyond what it reads and makes. Technique:
/// equivalence partition -- a filter applied once more to nothing. Oracle:
/// the price of an instruction and of a call.
#[test]
fn a_filter_applied_pays_for_its_instruction_and_its_call() {
    assert_eq!(
        needed("{{ s|safe|safe }}", "") - needed("{{ s|safe }}", ""),
        2
    );
}

/// What `template` pays for each of `count` items beyond what `reference`
/// does: `N` in each is the count, and what both pay for no items at all
/// is taken away.
fn paid_per_item(template: &str, reference: &str, count: usize) -> u64 {
    let paid = |count: usize| {
        let count = count.to_string();
        needed(&template.replace('N', &count), "") - needed(&reference.replace('N', &count), "")
    };
    paid(count) - paid(0)
}

/// Verifies: REQ-TEMPLATE-10. A filter that tests each item, adds them up
/// or looks up an attribute of each pays for that as a template does: two
/// fuel for each item tested -- the test's instruction and its call -- one
/// for each addition, and one for each part of an attribute's path, besides
/// the path read a character at a time. Technique:
/// equivalence partition -- the same items through the filter with and
/// without the work. Oracle: the price of an instruction and of a call.
#[test]
fn a_filter_that_works_on_each_item_pays_as_the_template_would() {
    for count in [1_usize, 10, 100] {
        let items = u64::try_from(count).expect("a small count");
        // Every item passes `number` as every one is true.
        assert_eq!(
            paid_per_item(
                "{{ (range(1, N + 1)|list)|select('number')|list|length }}",
                "{{ (range(1, N + 1)|list)|select|list|length }}",
                count
            ),
            2 * items,
            "select over {count}"
        );
        // An addition for each, beyond the item gone through.
        assert_eq!(
            paid_per_item(
                "{{ (range(N)|list)|sum }}",
                "{{ (range(N)|list)|length }}",
                count
            ),
            2 * items,
            "sum over {count}"
        );
        // Each part of an attribute's path looked up, as `.` would, and
        // the path read a character at a time: two parts more, and four
        // bytes more read, a fuel.
        assert_eq!(
            paid_per_item(
                "{{ (['a'] * N)|map(attribute='0.0.0')|list|length }}",
                "{{ (['a'] * N)|map(attribute='0')|list|length }}",
                count
            ),
            3 * items,
            "a path of three parts over {count}"
        );
        // Equal items, one group: the attribute's path read and looked up
        // and the item compared with its group's key, beyond what sorting
        // them pays. The first item makes the group, which no further one
        // does.
        assert_eq!(
            paid_per_item(
                "{{ (['a'] * N)|groupby(0)|length }}",
                "{{ (['a'] * N)|sort|length }}",
                count
            ) - paid_per_item(
                "{{ (['a'] * N)|groupby(0)|length }}",
                "{{ (['a'] * N)|sort|length }}",
                1
            ),
            3 * (items - 1),
            "groupby over {count}"
        );
    }
}

/// Verifies: REQ-TEMPLATE-10. A field of `format` pays as a call: Python's
/// `%` calls `str()` or `repr()` for it. Technique: equivalence partition
/// -- one field and one argument more. Oracle: the price of an instruction
/// (the argument loaded) and of a call (the field).
#[test]
fn a_field_of_format_pays_as_a_call() {
    for fields in 1_usize..4 {
        // The format as long whatever its fields, so that its own walk
        // pays alike.
        let template = |fields: usize| {
            let format = "%s".repeat(fields) + &"--".repeat(4 - fields);
            let arguments = vec!["1"; fields].join(", ");
            format!("{{{{ '{format}'|format({arguments}) }}}}")
        };
        assert_eq!(
            needed(&template(fields + 1), "") - needed(&template(fields), ""),
            2,
            "{fields} fields and one more"
        );
    }
}

/// Verifies: REQ-TEMPLATE-10. A filter that runs out of fuel while it looks
/// up an attribute of each item -- whose look-up answers a default where it
/// fails -- ends as out of fuel, never with a group or a sum made of what
/// it could not look up. Technique: boundary values -- every fuel from none
/// to what the render needs. Oracle: the render's own end.
#[test]
fn a_filter_that_runs_out_looking_up_an_attribute_ends_as_out_of_fuel() {
    for template in [
        "{{ (['ab', 'cd', 'ae']|groupby(0))|length }}",
        "{{ (['ab', 'cd', 'ae']|groupby('0.0'))|length }}",
        "{{ (['ab', 'cd']|map(attribute='0'))|list|length }}",
        "{{ (['ab', 'cd']|selectattr('0'))|list|length }}",
    ] {
        let enough = needed(template, "");
        for fuel in 0..=enough {
            let mut environment = Environment::new();
            environment.set_fuel(fuel);
            let compiled = environment
                .template_from_named_str("fuel", template)
                .unwrap_or_else(|error| panic!("{template}: {}", atomos_error::said(&error)));
            match compiled.render_to_write(Value::from(()), &mut std::io::sink()) {
                Ok(()) => assert_eq!(fuel, enough, "{template} rendered with {fuel}"),
                Err(error) => assert_eq!(
                    error.kind(),
                    ErrorKind::OutOfFuel,
                    "{template} with {fuel}: {}",
                    atomos_error::said(&error)
                ),
            }
        }
    }
}

/// Verifies: REQ-TEMPLATE-10. A value written out by a filter the host
/// registered -- a float through Rust's `to_string` -- is written whatever
/// fuel is left, and the render ends as out of fuel at its next
/// instruction: no panic, and the writing never fails for want of fuel.
/// Technique: boundary values -- every fuel from none to what the render
/// needs. Oracle: the render's own end.
#[test]
fn a_host_filter_writing_a_float_with_little_fuel_left_ends_as_out_of_fuel() {
    let template = "{{ 1.5|written }}";
    let renders = |fuel: Option<u64>| {
        let mut environment = Environment::new();
        environment.add_filter("written", |value: Value| Value::from(value.to_string()));
        if let Some(fuel) = fuel {
            environment.set_fuel(fuel);
        }
        let compiled = environment
            .template_from_named_str("fuel", template)
            .unwrap_or_else(|error| panic!("{template}: {}", atomos_error::said(&error)));
        let mut out = Vec::new();
        compiled
            .render_to_write(Value::from(()), &mut out)
            .map(|()| String::from_utf8(out).expect("UTF-8"))
    };
    assert_eq!(
        renders(None).expect("rendered with the default fuel"),
        "1.5"
    );
    let mut enough = None;
    for fuel in 0..64 {
        match renders(Some(fuel)) {
            Ok(text) => {
                assert_eq!(text, "1.5", "with {fuel}");
                enough.get_or_insert(fuel);
            }
            Err(error) => {
                assert!(enough.is_none(), "{fuel} ran out after less rendered");
                assert_eq!(
                    error.kind(),
                    ErrorKind::OutOfFuel,
                    "with {fuel}: {}",
                    atomos_error::said(&error)
                );
            }
        }
    }
    assert!(enough.is_some(), "rendered within 64");
}

/// Verifies: REQ-TEMPLATE-10. A sort pays a fuel for each comparison it makes, beyond
/// each item it goes through. Technique: equivalence partition -- a list
/// in order and one in reverse, which a stable sort finds as one run each
/// with a comparison for each item after the first. Oracle: `list`, which
/// goes through the items and makes the list as a sort does, and compares
/// nothing.
#[test]
fn a_sort_pays_a_fuel_for_each_comparison_it_makes() {
    for range in ["range(100)", "range(100)|reverse"] {
        let sorted = needed(&format!("{{{{ ({range}|list)|sort|length }}}}"), "");
        let listed = needed(&format!("{{{{ ({range}|list)|list|length }}}}"), "");
        assert_eq!(sorted - listed, 99, "{range}");
    }
}

proptest! {
    // Fewer than the tier's count: each case finds the least fuel of six
    // templates twice over by halving, some seventy renders a template.
    #![proptest_config(atomos_testkit::properties::with_cases(32))]

    /// Verifies: REQ-TEMPLATE-10. For any text, a filter priced by its walk pays at least
    /// a fuel for each so many characters it walks as its rate has bytes.
    /// Technique: property over any text of up to 64 characters. Oracle:
    /// the rate table: characters are never more than bytes.
    #[test]
    fn a_priced_filter_pays_at_least_a_fuel_for_each_of_its_rate_s_characters(
        text in "\\PC{0,64}",
    ) {
        let characters = u64::try_from(text.chars().count()).expect("a small count");
        for (template, rate) in [
            ("{{ s|wordcount }}", 4),
            ("{{ s|title|length }}", 2),
            ("{{ s|urlencode|length }}", 2),
            ("{{ s|tojson|length }}", 2),
            ("{{ s|striptags|length }}", 2),
            ("{{ s|wordwrap|length }}", 2),
        ] {
            prop_assert!(
                needed(template, &text) - needed(template, "") >= characters / rate,
                "{} over {:?}", template, text
            );
        }
    }
}

/// Every built-in that walks text, a list or a table, at the input that
/// makes it work hardest for what it pays -- characters that need Unicode's
/// tables, many short words, many character references, many floats, long
/// keys to lower, the widest pad -- each set once and then used until the
/// default fuel runs out. `{name}` is the case, `{set}` what it walks,
/// `{body}` what each pass does with it.
const WALLS: &[(&str, &str, &str)] = &[
    ("loop", "", ""),
    ("upper", "'a' * 8000000", "{{ s|upper|length }}"),
    (
        "upper-expanding",
        "'\u{390}' * 2000000",
        "{{ s|upper|length }}",
    ),
    ("lower", "'A' * 8000000", "{{ s|lower|length }}"),
    (
        "lower-sigma",
        "'A\u{3a3} ' * 2000000",
        "{{ s|lower|length }}",
    ),
    ("title", "'a-' * 4000000", "{{ s|title|length }}"),
    ("capitalize", "'A' * 8000000", "{{ s|capitalize|length }}"),
    (
        "replace",
        "'a' * 1000000",
        "{{ s|replace('a', 'bb')|length }}",
    ),
    (
        "replace-empty",
        "'a' * 1000000",
        "{{ s|replace('', '-')|length }}",
    ),
    ("trim", "' ' * 8000000", "{{ s|trim|length }}"),
    ("trim-chars", "'ab' * 4000000", "{{ s|trim('ab')|length }}"),
    (
        "trim-many-chars",
        "'\u{3a3}' * 4000000",
        "{{ s|trim('\u{e9}\u{1f600}abcdefgh' * 200000 ~ '\u{3a3}')|length }}",
    ),
    ("split", "'a' * 8000000", "{{ s|split|length }}"),
    (
        "split-separator",
        "('a' * 160 ~ ',') * 50000",
        "{{ s|split(',')|length }}",
    ),
    (
        "lines",
        "('a' * 160 ~ '\\n') * 50000",
        "{{ s|lines|length }}",
    ),
    ("reverse", "'a\u{e9}' * 2700000", "{{ s|reverse|length }}"),
    ("center", "''", "{{ s|center(65535)|length }}"),
    (
        "center-text",
        "'\u{e9}' * 4000000",
        "{{ s|center(4000001)|length }}",
    ),
    (
        "truncate",
        "'a ' * 4000000",
        "{{ s|truncate(7999990)|length }}",
    ),
    ("wordwrap", "'ab ' * 2000000", "{{ s|wordwrap(3)|length }}"),
    (
        "wordwrap-unicode",
        "'\u{e9}b ' * 2000000",
        "{{ s|wordwrap(3)|length }}",
    ),
    ("wordcount", "'ab ' * 4000000", "{{ s|wordcount }}"),
    (
        "wordcount-unicode",
        "'\u{e9}\u{e9} ' * 2600000",
        "{{ s|wordcount }}",
    ),
    (
        "urlencode",
        "'\u{e9}' * 1000000",
        "{{ s|urlencode|length }}",
    ),
    (
        "urlencode-table",
        "{'a b': 'c d' * 2000000}",
        "{{ s|urlencode|length }}",
    ),
    (
        "striptags-references",
        "('&amp' * 2000000) ~ '<x>'",
        "{{ s|striptags|length }}",
    ),
    (
        "striptags-names",
        "('&' ~ 'q' * 31) * 250000",
        "{{ s|striptags|length }}",
    ),
    (
        "striptags-tags",
        "'<' * 8000000",
        "{{ s|striptags|length }}",
    ),
    (
        "striptags-comments",
        "'<!--' * 2000000",
        "{{ s|striptags|length }}",
    ),
    (
        "striptags-spaces",
        "'a ' * 4000000",
        "{{ s|striptags|length }}",
    ),
    ("escape", "'<' * 4000000", "{{ s|escape|length }}"),
    ("forceescape", "'<' * 4000000", "{{ s|forceescape|length }}"),
    ("indent", "'a\\n' * 500000", "{{ s|indent(4)|length }}"),
    (
        "indent-zero",
        "'\\n' * 16000000",
        "{{ s|indent(0)|length }}",
    ),
    ("format-percent", "'%%' * 4000000", "{{ s|format|length }}"),
    ("format-width", "''", "{{ '%65535s'|format(s)|length }}"),
    (
        "format-text",
        "'\u{e9}' * 4000000",
        "{{ '%60000s'|format(s)|length }}",
    ),
    ("tojson", "'<' * 2000000", "{{ s|tojson|length }}"),
    (
        "tojson-unicode",
        "'\u{e9}' * 2000000",
        "{{ s|tojson|length }}",
    ),
    ("xmlattr", "{'a': '<' * 2000000}", "{{ s|xmlattr|length }}"),
    (
        "string-floats",
        "[10 ** 84.74] * 3000",
        "{{ s|string|length }}",
    ),
    (
        "batch-floats",
        "40 * [1, 'a', [2.5]]",
        "{{ (s[::-1]|batch(3000, 10 ** 84.74))|string|length }}",
    ),
    (
        "string-texts",
        "['a\u{85}\u{e9}\"' * 100] * 1000",
        "{{ s|string|length }}",
    ),
    ("join", "['ab' * 80] * 50000", "{{ s|join(',')|length }}"),
    ("int", "'0' * 8000000 ~ '1'", "{{ s|int }}"),
    ("float", "'0' * 8000000 ~ '1.5'", "{{ s|float }}"),
    ("length", "'\u{e9}' * 8000000", "{{ s|length }}"),
    ("list", "'a' * 100000", "{{ s|list|length }}"),
    (
        "sort",
        "range(100000)|map('string')|list",
        "{{ s|sort|first }}",
    ),
    (
        "sort-long",
        "['A' * 160] * 50000",
        "{{ s|sort|first|length }}",
    ),
    (
        "unique",
        "range(100000)|map('string')|list",
        "{{ s|unique|list|length }}",
    ),
    (
        "unique-long",
        "['A' * 160] * 50000",
        "{{ s|unique|list|length }}",
    ),
    (
        "dictsort",
        "dict(range(100000)|map('string')|zip(range(100000)))",
        "{{ s|dictsort|length }}",
    ),
    ("min", "['A' * 160] * 50000", "{{ s|min|length }}"),
    (
        "groupby",
        "range(100000)|map('string')|list",
        "{{ s|groupby(0)|length }}",
    ),
    (
        "map",
        "['a' * 80] * 100000",
        "{{ s|map('upper')|list|length }}",
    ),
    (
        "select",
        "range(100000)|list",
        "{{ s|select('odd')|list|length }}",
    ),
    ("sum", "range(100000)|list", "{{ s|sum }}"),
    (
        "attribute-path",
        "'0.' * 4000000 ~ '0'",
        "{{ ['a']|map(attribute=s)|list|length }}",
    ),
    ("in", "'a' * 8000000", "{{ 'a' * 2000 ~ 'b' in s }}"),
    ("is-lower", "'a' * 8000000", "{{ s is lower }}"),
    ("equal", "'a' * 8000000", "{{ s == s ~ '' }}"),
    (
        "slice-reverse",
        "'\u{e9}' * 4000000",
        "{{ s[::-1]|length }}",
    ),
    ("index", "'\u{e9}' * 4000000", "{{ s[3999999] }}"),
    ("upper-short", "'ab'", "{% set n = s|upper %}"),
    ("title-short", "'ab cd'", "{% set n = s|title %}"),
    ("wordwrap-short", "'ab cd'", "{% set n = s|wordwrap(3) %}"),
    ("wordcount-short", "'ab cd'", "{% set n = s|wordcount %}"),
    (
        "striptags-short",
        "'<a>&amp;</a>'",
        "{% set n = s|striptags %}",
    ),
    ("urlencode-short", "'a b'", "{% set n = s|urlencode %}"),
    ("format-short", "'ab'", "{% set n = '%5s'|format(s) %}"),
    (
        "trim-chars-short",
        "'a'",
        "{% set n = s|trim('abcdefgh\u{e9}') %}",
    ),
    ("float-short", "2.5", "{% set n = s|string %}"),
];

/// A case's template: `s` set once, then the body in a loop that only the
/// fuel ends.
fn wall(set: &str, body: &str) -> String {
    let set = if set.is_empty() {
        String::new()
    } else {
        format!("{{% set s = {set} %}}")
    };
    format!(
        "{set}{{% for a in range(100000) %}}{{% for b in range(100000) %}}{body}{{% endfor %}}{{% endfor %}}"
    )
}

/// What names the one case a process of the measurement runs.
const CASE: &str = "ATOMOS_FUEL_WALL_CASE";

/// The most the process has held resident, in mebibytes: the kernel's
/// high-water mark (`VmHWM`, proc(5)).
fn peak_mebibytes() -> f64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))
        .and_then(|kib| kib.trim().trim_end_matches("kB").trim().parse::<f64>().ok())
        .map_or(f64::NAN, |kib| kib / 1024.0)
}

/// Renders the case `name` with the default fuel, in this process, and says
/// its line: how long the render ran, the most the process held, and how
/// the render ended.
fn measured(name: &str) -> String {
    let (_, set, body) = WALLS
        .iter()
        .find(|(case, ..)| *case == name)
        .unwrap_or_else(|| panic!("no case {name}"));
    let source = wall(set, body);
    let environment = Environment::new();
    let template = environment
        .template_from_named_str(name, &source)
        .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
    let started = Instant::now();
    let ended = template.render_to_write(Value::from(()), &mut std::io::sink());
    let seconds = started.elapsed().as_secs_f64();
    let ended = match ended {
        Ok(()) => "rendered".to_owned(),
        Err(error) if error.kind() == ErrorKind::OutOfFuel => "out of fuel".to_owned(),
        Err(error) => atomos_error::said(&error),
    };
    format!("{name}\t{seconds:.3}\t{:.1}\t{ended}", peak_mebibytes())
}

/// The fuel wall, case by case, each in a process of its own so that what
/// it held at most is its own: how long one render with the default fuel
/// runs before the fuel ends it, the most the process held resident, and
/// how the render ended. A line of tab-separated fields each, for
/// measurement 0419's table; a case past a minute of its process's time is
/// said as such.
#[test]
#[ignore = "a measurement: run it with --ignored when the fuel's prices or a built-in that walks text, a list or a table change, in a release build on a build VM (measurement 0419)"]
fn the_fuel_wall_of_every_built_in_that_walks_text_a_list_or_a_table() {
    if let Ok(name) = std::env::var(CASE) {
        println!("{}", measured(&name));
        return;
    }
    let program = std::env::current_exe().expect("the test program");
    println!("case\tseconds\tpeak MiB\tended");
    for (name, ..) in WALLS {
        let run = Run::new(&program)
            .args([
                "--exact",
                "the_fuel_wall_of_every_built_in_that_walks_text_a_list_or_a_table",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CASE, name)
            .timeout(Timeout::Start)
            .output();
        match run {
            Ok(output) => {
                // libtest says the test's name before what the test prints,
                // on the same line.
                let said = String::from_utf8_lossy(&output.stdout);
                let line = said
                    .lines()
                    .find_map(|line| line.find(&format!("{name}\t")).map(|at| &line[at..]))
                    .map_or_else(|| format!("{name}\t\t\t{}", output.status), str::to_owned);
                println!("{line}");
            }
            Err(error) => println!("{name}\t\t\t{}", atomos_error::said(&error)),
        }
    }
}
