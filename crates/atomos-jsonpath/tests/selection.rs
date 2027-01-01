// SPDX-License-Identifier: Apache-2.0

//! Queries read and selected, by equivalence partition and boundary value,
//! each against RFC 9535's text: the RFC's own examples, a query that
//! selects nothing, one node or many, every selector on every kind of
//! value, the comparisons and functions of filters, the refusals with
//! where they stand and what they say, and each bound at its limit and
//! one past it.

mod common;

use atomos_json::{Value, json};
use atomos_jsonpath::{Exceeded, LONGEST_QUERY, MOST_DEPTH, MOST_WORK, Query, equal};

use common::{paths, query, refusal, selected};

/// The example value of RFC 9535, section 1.5, Figure 1.
fn bookstore() -> Value {
    json!({ "store": {
        "book": [
            { "category": "reference", "author": "Nigel Rees",
              "title": "Sayings of the Century", "price": 8.95 },
            { "category": "fiction", "author": "Evelyn Waugh",
              "title": "Sword of Honour", "price": 12.99 },
            { "category": "fiction", "author": "Herman Melville",
              "title": "Moby Dick", "isbn": "0-553-21311-3", "price": 8.99 },
            { "category": "fiction", "author": "J. R. R. Tolkien",
              "title": "The Lord of the Rings", "isbn": "0-395-19395-8",
              "price": 22.99 }
        ],
        "bicycle": { "color": "red", "price": 399 }
    }})
}

/// Specification example, RFC 9535 section 1.5, Table 2: each query's
/// intended result over Figure 1, as Normalized Paths, an object's members
/// in the order of their names.
#[test]
fn the_rfc_s_bookstore_examples_select_their_intended_results() {
    let store = bookstore();
    let books = |indexes: &[usize]| -> Vec<String> {
        indexes
            .iter()
            .map(|index| format!("$['store']['book'][{index}]"))
            .collect()
    };
    let authors: Vec<String> = books(&[0, 1, 2, 3])
        .into_iter()
        .map(|book| format!("{book}['author']"))
        .collect();
    assert_eq!(paths("$.store.book[*].author", &store), authors);
    assert_eq!(paths("$..author", &store), authors);
    assert_eq!(
        paths("$.store.*", &store),
        ["$['store']['bicycle']", "$['store']['book']"]
    );
    assert_eq!(
        paths("$.store..price", &store),
        [
            "$['store']['bicycle']['price']",
            "$['store']['book'][0]['price']",
            "$['store']['book'][1]['price']",
            "$['store']['book'][2]['price']",
            "$['store']['book'][3]['price']",
        ]
    );
    assert_eq!(paths("$..book[2]", &store), books(&[2]));
    assert_eq!(
        selected("$..book[2].author", &store),
        [(
            "$['store']['book'][2]['author']".to_owned(),
            json!("Herman Melville")
        )]
    );
    assert_eq!(paths("$..book[2].publisher", &store), common::NONE);
    assert_eq!(paths("$..book[-1]", &store), books(&[3]));
    assert_eq!(paths("$..book[0,1]", &store), books(&[0, 1]));
    assert_eq!(paths("$..book[:2]", &store), books(&[0, 1]));
    assert_eq!(paths("$..book[?@.isbn]", &store), books(&[2, 3]));
    assert_eq!(paths("$..book[?@.price<10]", &store), books(&[0, 2]));
    assert_eq!(paths("$..*", &store).len(), 27);
}

/// Specification example, RFC 9535 section 2.4.9, Table 14: each query of
/// the five functions the RFC defines read where it is well typed and
/// refused where it is not.
#[test]
fn the_rfc_s_function_examples_are_typed_as_the_rfc_says() {
    for well_typed in [
        "$[?length(@) < 3]",
        "$[?count(@.*) == 1]",
        "$[?match(@.timezone, 'Europe/.*')]",
        "$[?value(@..color) == \"red\"]",
    ] {
        assert!(Query::read(well_typed).is_ok(), "{well_typed}");
    }
    for ill_typed in [
        "$[?length(@.*) < 3]",
        "$[?count(1) == 1]",
        "$[?match(@.timezone, 'Europe/.*') == true]",
        "$[?value(@..color)]",
    ] {
        assert!(Query::read(ill_typed).is_err(), "{ill_typed}");
    }
}

/// Specification example, RFC 9535 section 2.7.1, Table 18: a query's
/// node said by its Normalized Path.
#[test]
fn the_rfc_s_normalized_path_examples_are_said_as_the_rfc_says() {
    let document = json!({"a": {"b": [0, 1, 2]}, "\u{b}": 1});
    assert_eq!(paths("$.a", &document), ["$['a']"]);
    assert_eq!(paths("$.a.b[1]", &document), ["$['a']['b'][1]"]);
    assert_eq!(paths("$.a.b[-3]", &document), ["$['a']['b'][0]"]);
    assert_eq!(paths("$.a.b[1:2]", &document), ["$['a']['b'][1]"]);
    assert_eq!(paths("$[\"\\u000B\"]", &document), ["$['\\u000b']"]);
    assert_eq!(paths("$[\"\\u0061\"]", &document), ["$['a']"]);
}

/// Equivalence partition of a result's size: a query selecting nothing,
/// one node, and many, the same node as often as it is selected (RFC
/// 9535, section 2.1.2).
#[test]
fn a_query_selects_nothing_one_node_or_many_and_a_node_as_often_as_selected() {
    let document = json!({"a": [1, 2, 3]});
    assert_eq!(paths("$.b", &document), common::NONE);
    assert_eq!(paths("$.a[1]", &document), ["$['a'][1]"]);
    assert_eq!(
        paths("$.a[*]", &document),
        ["$['a'][0]", "$['a'][1]", "$['a'][2]"]
    );
    assert_eq!(paths("$.a[0,0]", &document), ["$['a'][0]", "$['a'][0]"]);
    assert_eq!(paths("$", &document), ["$"]);
}

/// Equivalence partition of each selector over each kind of value: a name
/// selects of an object alone, an index and a slice of an array alone, a
/// wildcard and a filter of both, and none of them of a primitive value.
#[test]
fn each_selector_selects_of_the_kinds_of_value_it_applies_to_alone() {
    let document = json!({"object": {"0": "zero", "a": 1}, "array": ["x", "y"], "number": 7});
    assert_eq!(paths("$.object['a']", &document), ["$['object']['a']"]);
    assert_eq!(paths("$.array['a']", &document), common::NONE);
    assert_eq!(paths("$.object[0]", &document), common::NONE);
    assert_eq!(paths("$.object[0:1]", &document), common::NONE);
    assert_eq!(paths("$.array[0]", &document), ["$['array'][0]"]);
    assert_eq!(paths("$.array[-2]", &document), ["$['array'][0]"]);
    assert_eq!(paths("$.array[2]", &document), common::NONE);
    assert_eq!(paths("$.array[-3]", &document), common::NONE);
    assert_eq!(
        paths("$.object.*", &document),
        ["$['object']['0']", "$['object']['a']"]
    );
    assert_eq!(paths("$.array[?@ == 'y']", &document), ["$['array'][1]"]);
    assert_eq!(paths("$.object[?@ == 1]", &document), ["$['object']['a']"]);
    for primitive in [
        "$.number.*",
        "$.number[0]",
        "$.number[:]",
        "$.number['a']",
        "$.number[?@]",
    ] {
        assert_eq!(paths(primitive, &document), common::NONE, "{primitive}");
    }
}

/// Equivalence partition of a slice's step (RFC 9535, section 2.3.4.2.2):
/// forwards, backwards with its defaults, zero, and bounds beyond the
/// array clamped to it.
#[test]
fn a_slice_selects_forwards_backwards_or_nothing_by_its_step() {
    let document = json!([0, 1, 2, 3, 4]);
    let indexes = |text: &str| -> Vec<Value> {
        selected(text, &document)
            .into_iter()
            .map(|(_, value)| value)
            .collect()
    };
    assert_eq!(indexes("$[1:4:2]"), [json!(1), json!(3)]);
    assert_eq!(
        indexes("$[::-1]"),
        [json!(4), json!(3), json!(2), json!(1), json!(0)]
    );
    assert_eq!(indexes("$[3:0:-2]"), [json!(3), json!(1)]);
    assert_eq!(indexes("$[::0]"), common::NONE);
    assert_eq!(indexes("$[-100:100]").len(), 5);
    assert_eq!(indexes("$[4:1]"), common::NONE);
    assert_eq!(indexes("$[1:4:-1]"), common::NONE);
    assert_eq!(indexes("$[ 1 : 3 : 1 ]"), [json!(1), json!(2)]);
    assert_eq!(indexes("$[1: :]"), [json!(1), json!(2), json!(3), json!(4)]);
}

/// Equivalence partition of the order a descendant segment visits in
/// (RFC 9535, section 2.5.2.2): a node before its descendants, an array's
/// elements in their order, an object's members in the order of their
/// names' Unicode scalar values -- the order RFC 9535 leaves open, which
/// `atomos-json`'s map gives.
#[test]
fn a_descendant_segment_visits_a_node_before_its_descendants_in_document_order() {
    let document = json!({"b": [{"a": 1}, {"a": 2}], "a": {"a": 3}, "\u{e9}": {"a": 4}});
    let values: Vec<Value> = selected("$..a", &document)
        .into_iter()
        .map(|(_, value)| value)
        .collect();
    assert_eq!(
        values,
        [json!({"a": 3}), json!(3), json!(1), json!(2), json!(4)]
    );
    assert_eq!(
        paths("$..[0]", &json!([[1, [2]], 3])),
        ["$[0]", "$[0][0]", "$[0][1][0]"]
    );
}

/// Equivalence partition of a comparison's sides (RFC 9535, section
/// 2.3.5.2.2): Nothing equals Nothing alone and is ordered with nothing,
/// numbers compare by their value, strings by their scalar values, other
/// kinds are equal to themselves and ordered with nothing, arrays and
/// objects deeply.
#[test]
fn a_comparison_holds_as_the_rfc_defines_it_for_each_kind_of_side() {
    let document = json!({
        "integer": 1, "float": 1.0, "exponent": 1e0, "large": 9_007_199_254_740_993_u64,
        "string": "b", "true": true, "null": null,
        "array": [1, {"x": [2]}], "same": [1.0, {"x": [2]}],
        "object": {"k": 1}, "other": {"k": 2},
    });
    let holds = |filter: &str| -> bool {
        !paths(&format!("$[?{filter}]"), &json!([document.clone()])).is_empty()
    };
    let truths = [
        "@.missing == @.absent",
        "@.missing <= @.absent",
        "@.missing >= @.absent",
        "@.integer == @.float",
        "@.integer == @.exponent",
        "@.integer == 1.0e0",
        "@.large == 9007199254740993",
        "@.large > 9007199254740992",
        "@.large != 9007199254740992.0",
        "@.integer < 1.5",
        "@.integer >= -0",
        "@.string > 'a'",
        "@.string < 'ba'",
        "'' < @.string",
        "@.true == true",
        "@.true != false",
        "@.null == null",
        "@.array == @.same",
        "@.object != @.other",
        "@.object == @.object",
        "@.string == \"b\"",
        "@.integer == 1e400 || @.integer < 1e400",
        "@.integer > -1e400",
        "$[0].integer == 1",
        "@['integer'] == @.float",
    ];
    for truth in truths {
        assert!(holds(truth), "{truth}");
    }
    let falsities = [
        "@.missing == null",
        "@.missing < @.absent",
        "@.missing < 1",
        "1 > @.missing",
        "@.true < true",
        "@.null < null",
        "@.array < @.same",
        "@.object == @.array",
        "@.string == 1",
        "@.integer == '1'",
        "@.true == 1",
        "@.integer > 1",
    ];
    for falsity in falsities {
        assert!(!holds(falsity), "{falsity}");
    }
}

/// Equivalence partition of the logical operators and their precedence
/// (RFC 9535, section 2.3.5.1, Table 10): `!` before `&&` before `||`,
/// parentheses first, an existence test true where its query selects a
/// node, whatever its value.
#[test]
fn logical_operators_hold_by_their_precedence_and_an_existence_test_by_a_node() {
    let document = json!([{"a": false}, {"b": null}, {"a": 1, "b": 2}, {}]);
    let indexes = |filter: &str| paths(&format!("$[?{filter}]"), &document);
    assert_eq!(indexes("@.a"), ["$[0]", "$[2]"]);
    assert_eq!(indexes("!@.a"), ["$[1]", "$[3]"]);
    assert_eq!(indexes("@.a && @.b"), ["$[2]"]);
    assert_eq!(indexes("@.a || @.b"), ["$[0]", "$[1]", "$[2]"]);
    assert_eq!(indexes("!@.a && !@.b"), ["$[3]"]);
    assert_eq!(indexes("!(@.a || @.b)"), ["$[3]"]);
    assert_eq!(indexes("@.a || @.b && @.a"), ["$[0]", "$[2]"]);
    assert_eq!(indexes("(@.a || @.b) && @.a"), ["$[0]", "$[2]"]);
    assert_eq!(indexes("@.a && @.b || !@.a && !@.b"), ["$[2]", "$[3]"]);
    assert_eq!(indexes("@.*"), ["$[0]", "$[1]", "$[2]"]);
    assert_eq!(indexes("$[3]"), ["$[0]", "$[1]", "$[2]", "$[3]"]);
}

/// Equivalence partition of the functions of a value result (RFC 9535,
/// sections 2.4.4, 2.4.5 and 2.4.8): `length` of a string in scalar values,
/// of an array, of an object, and Nothing of anything else; `count` of a
/// nodelist; `value` of one node, and Nothing of none or of several.
#[test]
fn the_functions_of_a_value_result_give_what_the_rfc_defines() {
    let document = json!([
        {"v": "\u{1F600}ab"}, {"v": [1, 2, 3]}, {"v": {"a": 1, "b": 2, "c": 3}},
        {"v": 3}, {"v": true}, {},
    ]);
    let indexes = |filter: &str| paths(&format!("$[?{filter}]"), &document);
    assert_eq!(indexes("length(@.v) == 3"), ["$[0]", "$[1]", "$[2]"]);
    assert_eq!(
        indexes("length(@.v) == @.missing"),
        ["$[3]", "$[4]", "$[5]"]
    );
    assert_eq!(indexes("length('') == 0").len(), 6);
    assert_eq!(indexes("count(@.v.*) == 3"), ["$[1]", "$[2]"]);
    assert_eq!(indexes("count(@..*) == 1"), ["$[0]", "$[3]", "$[4]"]);
    assert_eq!(indexes("value(@.v) == 3"), ["$[3]"]);
    assert_eq!(indexes("value(@.v.*) == 1"), Vec::<String>::new());
    assert_eq!(indexes("value(@.v[0]) == 1"), ["$[1]"]);
    assert_eq!(indexes("value(@.nothing) == @.nothing").len(), 6);
    assert_eq!(indexes("length(length(@.v)) == @.x").len(), 6);
    assert_eq!(indexes("count($[*]) == 6").len(), 6);
}

/// Equivalence partition of a literal pattern of `match` and `search`
/// (RFC 9535, sections 2.4.6 and 2.4.7; RFC 9485, section 8): an I-Regexp
/// is matched; a text RFC 9485's grammar refuses makes the test false, as
/// the RFC says; and an I-Regexp past a bound of this crate's -- its
/// program, or its groups' nesting -- is refused with the query, at the
/// pattern, so that it is never silently false.
#[test]
fn a_literal_pattern_past_a_bound_is_refused_and_one_no_i_regexp_is_false() {
    let document = json!(["ab", "b"]);
    assert_eq!(paths("$[?match(@, 'a.')]", &document), ["$[0]"]);
    assert_eq!(paths("$[?search(@, 'b')]", &document), ["$[0]", "$[1]"]);
    assert_eq!(paths("$[?search(@, '[')]", &document), common::NONE);
    assert_eq!(paths("$[?!match(@, '[')]", &document), ["$[0]", "$[1]"]);
    assert_eq!(
        refusal("$[?match(@, 'a{10001}')]"),
        "at character 13: expected a regexp whose program, and each part of it, holds at most \
         10000 instructions, found what makes it larger at character 2 of the pattern"
    );
    let deep = format!("$[?search(@, '{}a{}')]", "(".repeat(65), ")".repeat(65));
    assert_eq!(
        refusal(&deep),
        "at character 14: expected a regexp whose groups nest at most 64 deep, found a group \
         deeper at character 65 of the pattern"
    );
    assert!(Query::read("$[?match(@, 'a{10000}')]").is_ok());
}

/// Equivalence partition of a literal pattern no text matches (RFC 9535,
/// section 2.4.6), the oracle RFC 9485's grammar: a text that is no
/// I-Regexp and a literal that is no string -- a number, a truth value,
/// `null` -- are read, the test false as the RFC says, and said where the
/// pattern begins, the first of two; an I-Regexp, and a pattern a query
/// finds, are none.
#[test]
fn a_pattern_no_text_matches_is_said_where_it_begins_and_its_test_is_false() {
    let unmatchable = |text: &str| {
        Query::read(text)
            .expect("a query")
            .unmatchable()
            .map(ToString::to_string)
    };
    assert_eq!(unmatchable("$[?match(@, 'a.')]"), None);
    assert_eq!(unmatchable("$[?search(@, @.pattern)]"), None);
    assert_eq!(unmatchable("$.a"), None);
    let said = unmatchable("$[?search(@, '[')]").expect("said");
    assert!(
        said.starts_with("at character 14: expected ") && said.ends_with("of the pattern"),
        "{said}"
    );
    for (literal, found) in [
        ("1", "a number"),
        ("true", "a truth value"),
        ("null", "null"),
    ] {
        assert_eq!(
            unmatchable(&format!("$[?match(@.n, {literal})]")),
            Some(format!(
                "at character 15: expected a string, an I-Regexp, found {found}"
            ))
        );
    }
    assert_eq!(
        unmatchable("$[?match(@.n, 1) || search(@, '[')]"),
        Some("at character 15: expected a string, an I-Regexp, found a number".to_owned())
    );
    let document = json!([{"n": "1"}, "x"]);
    assert_eq!(paths("$[?match(@.n, 1)]", &document), common::NONE);
    assert_eq!(paths("$[?!match(@.n, 1)]", &document), ["$[0]", "$[1]"]);
}

/// Equivalence partition of what a singular query reaches (RFC 9535,
/// section 2.3.5.1): a name of an object, an index from either end of an
/// array, and nothing where a step finds no member or no element.
#[test]
fn a_singular_query_reaches_one_node_or_nothing() {
    let document = json!([{"a": [10, 20]}]);
    let indexes = |filter: &str| paths(&format!("$[?{filter}]"), &document);
    assert_eq!(indexes("@.a[1] == 20"), ["$[0]"]);
    assert_eq!(indexes("@.a[-1] == 20"), ["$[0]"]);
    assert_eq!(indexes("@.a[-3] == @.none"), ["$[0]"]);
    assert_eq!(indexes("@.a[2] == @.none"), ["$[0]"]);
    assert_eq!(indexes("@.a.b == @.none"), ["$[0]"]);
    assert_eq!(indexes("@[0] == @.none"), ["$[0]"]);
    assert_eq!(indexes("$[0]['a'][0] == 10"), ["$[0]"]);
}

/// Equivalence partition of a singular query (RFC 9535, section
/// 2.3.5.1), the one query a comparison takes: names and indexes alone,
/// each in a child segment, no blank inside a bracket; a wildcard, a
/// slice, a descendant segment, two selectors in one bracket, or a blank
/// inside one make a query that is none, which a comparison refuses.
#[test]
fn a_comparison_takes_a_singular_query_of_names_and_indexes_alone() {
    let compared = |query: &str| Query::read(&format!("$[?{query} == 0]"));
    for singular in ["$", "$.a", "$['a'][0][-1]", "$ .a [0]", "$[\"a\"]"] {
        assert!(compared(singular).is_ok(), "{singular}");
    }
    for plural in [
        "$.*",
        "$[0:1]",
        "$..a",
        "$['a','b']",
        "$[ 0]",
        "$[0 ]",
        "$[?@]",
    ] {
        assert!(compared(plural).is_err(), "{plural}");
    }
}

/// Equivalence partition of a query's identity: its `Display` is the text
/// it was read from, and two queries are equal where their texts are.
#[test]
fn a_query_says_the_text_it_was_read_from_and_is_equal_by_it() {
    let text = "$ ['a'] [?@.b == 'c']";
    assert_eq!(query(text).to_string(), text);
    assert_eq!(query("$.a"), query("$.a"));
    assert_ne!(query("$.a"), query("$['a']"));
    assert_eq!(query("$.a").clone(), query("$.a"));
}

/// Equivalence partition of the public equality (RFC 9535, section
/// 2.3.5.2.2): numbers by their value, arrays in order and of one length,
/// objects by their names and values, other kinds by themselves.
#[test]
fn equality_is_the_rfc_s_for_each_kind_of_value() {
    assert!(equal(&json!(1), &json!(1.0)));
    assert!(equal(&json!(-0.0), &json!(0)));
    assert!(!equal(
        &json!(9_007_199_254_740_993_u64),
        &json!(9_007_199_254_740_992.0)
    ));
    assert!(equal(&json!(u64::MAX), &json!(u64::MAX)));
    assert!(!equal(&json!(u64::MAX), &json!(-1)));
    assert!(equal(&json!([1, [2.0]]), &json!([1.0, [2]])));
    assert!(!equal(&json!([1, 2]), &json!([2, 1])));
    assert!(!equal(&json!([1]), &json!([1, 1])));
    assert!(equal(
        &json!({"a": 1, "b": [true]}),
        &json!({"b": [true], "a": 1.0})
    ));
    assert!(!equal(&json!({"a": 1}), &json!({"b": 1})));
    assert!(!equal(&json!({"a": 1}), &json!({"a": 1, "b": 1})));
    assert!(equal(&json!(null), &json!(null)));
    assert!(!equal(&json!(true), &json!(false)));
    assert!(!equal(&json!("1"), &json!(1)));
    assert!(equal(&json!(["ab"]), &json!(["ab"])));
    assert!(!equal(&json!(["ab"]), &json!(["abc"])));
}

/// Equivalence partition of the refusals, one of each: where a query
/// stops being one, what was expected there, and what was found, as one
/// English line (CONTRIBUTING §6).
#[test]
fn a_query_is_refused_where_it_stops_being_one_with_what_was_expected() {
    for (text, said) in REFUSALS.iter().copied() {
        assert_eq!(refusal(text), said, "{text:?}");
    }
    let found = Query::read("$.1")
        .err()
        .map(|refusal| (refusal.at(), refusal.expected()));
    assert_eq!(found, Some((3, "a name or a wildcard after a dot")));
}

/// Each refusal of a query, and what it says.
const REFUSALS: &[(&str, &str)] = &[
    (
        "",
        "at character 1: expected '$', which a query begins with, found the end of the text",
    ),
    (
        " $",
        "at character 1: expected '$', which a query begins with, found a space",
    ),
    (
        "$ ",
        "at character 2: expected a segment, '.' or '[', or the end of the query, found a space",
    ),
    (
        "$..",
        "at character 4: expected a name, '*' or '[' after '..', found the end of the text",
    ),
    (
        "$.1",
        "at character 3: expected a name or a wildcard after a dot, found '1'",
    ),
    (
        "$[1 2]",
        "at character 5: expected ',' or ']' after a selector, found '2'",
    ),
    (
        "$[#]",
        "at character 3: expected a selector: a name in quotes, '*', an index, a slice, or '?' and a filter, found '#'",
    ),
    (
        "$[-0]",
        "at character 4: expected a digit from 1 to 9 after '-', found '0'",
    ),
    (
        "$[01]",
        "at character 4: expected an integer without a leading 0, found '1'",
    ),
    ("$[-]", "at character 4: expected a digit, found ']'"),
    (
        "$[9007199254740992]",
        "at character 3: expected an integer from -9007199254740991 to 9007199254740991, I-JSON's exact integers, found one beyond them",
    ),
    (
        "$['a",
        "at character 5: expected the string's closing quote, found the end of the text",
    ),
    (
        "$['\u{1}']",
        "at character 4: expected a character of a string, a control character written as an escape, found U+0001",
    ),
    (
        "$['\\x']",
        "at character 5: expected an escape: \\b, \\f, \\n, \\r, \\t, \\/, \\\\, \\' or \\u and four hexadecimal digits, found 'x'",
    ),
    (
        "$[\"\\'\"]",
        "at character 5: expected an escape: \\b, \\f, \\n, \\r, \\t, \\/, \\\\, \\\" or \\u and four hexadecimal digits, found '''",
    ),
    (
        "$['\\uD800']",
        "at character 10: expected a low surrogate's escape, \\uDC00 to \\uDFFF, after a high one's, found '''",
    ),
    (
        "$['\\uD800\\u0041']",
        "at character 12: expected a low surrogate, DC00 to DFFF, after a high surrogate's escape, found another code point",
    ),
    (
        "$['\\uDC00']",
        "at character 6: expected a Unicode scalar value, or a high surrogate before a low one, found a low surrogate alone",
    ),
    (
        "$['\\u00G0']",
        "at character 8: expected a hexadecimal digit of a \\u escape, found 'G'",
    ),
    (
        "$[?(@.a]",
        "at character 8: expected '&&', '||' or ')', found ']'",
    ),
    (
        "$[?#]",
        "at character 4: expected a literal, a query, or a function, found '#'",
    ),
    (
        "$[?@.a==]",
        "at character 9: expected a literal, a query, or a function, found ']'",
    ),
    (
        "$[?@.a==01]",
        "at character 10: expected a number without a leading 0, found '1'",
    ),
    ("$[?@.a==-]", "at character 10: expected a digit, found ']'"),
    (
        "$[?@.a==1.]",
        "at character 11: expected a digit after the decimal point, found ']'",
    ),
    (
        "$[?@.a==1e]",
        "at character 11: expected a digit of the exponent, found ']'",
    ),
    (
        "$[?@.a==truex]",
        "at character 9: expected a literal, a query, or a function, found the word 'truex'",
    ),
    (
        "$[?foo(@)]",
        "at character 4: expected a function of RFC 9535: length, count, match, search or value, found the function 'foo'",
    ),
    (
        "$[?length(@ @)]",
        "at character 13: expected ',' or ')' after a function's argument, found '@'",
    ),
    (
        "$[?length(@, @)==1]",
        "at character 4: expected one argument to length(), found 2 arguments",
    ),
    (
        "$[?count()==1]",
        "at character 4: expected one argument to count(), found 0 arguments",
    ),
    (
        "$[?value(@,@)==1]",
        "at character 4: expected one argument to value(), found 2 arguments",
    ),
    (
        "$[?match(@)]",
        "at character 4: expected two arguments to match() and search(): a text and an I-Regexp, found 1 argument",
    ),
    (
        "$[?1]",
        "at character 4: expected a test -- a query, match() or search() -- or a comparison, found a literal",
    ),
    (
        "$[?!1]",
        "at character 5: expected a test -- a query, match() or search() -- or a comparison, found a literal",
    ),
    (
        "$[?length(@)]",
        "at character 4: expected a test -- a query, match() or search() -- or a comparison, found a function of a value result",
    ),
    (
        "$[?@.* == 1]",
        "at character 4: expected a value: a literal, a singular query, or length(), count() or value(), found a query that may select more than one node",
    ),
    (
        "$[?match(@, 'a') == true]",
        "at character 4: expected a value: a literal, a singular query, or length(), count() or value(), found a function of a logical result",
    ),
    (
        "$[?length(@ == 1) == 1]",
        "at character 11: expected a value: a literal, a singular query, or length(), count() or value(), found a logical expression",
    ),
    (
        "$[?count(1) == 1]",
        "at character 10: expected a query, whose nodes count() and value() take, found a literal",
    ),
    (
        "$[?@ = 1]",
        "at character 6: expected ',' or ']' after a selector, found '='",
    ),
];

/// Boundary value of [`LONGEST_QUERY`]: a query of as many bytes is read,
/// one byte longer refused at the character that crosses the bound, a
/// character of several bytes counted as one.
#[test]
fn a_query_of_the_longest_length_is_read_and_one_byte_longer_refused() {
    let name = |length: usize| format!("$['{}']", "a".repeat(length - 5));
    assert_eq!(name(LONGEST_QUERY).len(), LONGEST_QUERY);
    assert!(Query::read(&name(LONGEST_QUERY)).is_ok());
    assert_eq!(
        refusal(&name(LONGEST_QUERY + 1)),
        "at character 4097: expected a query of at most 4096 bytes, found a longer one"
    );
    let wide = format!("$['{}\u{e9}']", "a".repeat(LONGEST_QUERY - 6));
    assert_eq!(wide.len(), LONGEST_QUERY + 1);
    assert_eq!(
        refusal(&wide),
        "at character 4096: expected a query of at most 4096 bytes, found a longer one"
    );
}

/// Boundary value of [`MOST_DEPTH`]: filters, parentheses and functions
/// nested as deep as it says are read, one level deeper refused where
/// that level opens.
#[test]
fn a_query_nested_to_the_most_depth_is_read_and_one_level_deeper_refused() {
    let filters = |depth: usize| format!("${}{}", "[?@".repeat(depth), "]".repeat(depth));
    assert!(Query::read(&filters(MOST_DEPTH)).is_ok());
    assert_eq!(
        refusal(&filters(MOST_DEPTH + 1)),
        format!(
            "at character {}: expected a query nested at most 64 deep, in filters, parentheses \
             and functions, found a level deeper",
            3 * MOST_DEPTH + 3
        )
    );
    let parentheses =
        |depth: usize| format!("$[?{}@{}]", "(".repeat(depth - 1), ")".repeat(depth - 1));
    assert!(Query::read(&parentheses(MOST_DEPTH)).is_ok());
    assert!(Query::read(&parentheses(MOST_DEPTH + 1)).is_err());
    let functions = |depth: usize| {
        format!(
            "$[?{}@{} == 1]",
            "length(".repeat(depth - 1),
            ")".repeat(depth - 1)
        )
    };
    assert!(Query::read(&functions(MOST_DEPTH)).is_ok());
    assert!(Query::read(&functions(MOST_DEPTH + 1)).is_err());
    let nested = paths(&filters(3), &json!([[[[1]]]]));
    assert_eq!(nested, ["$[0]"]);
}

/// Boundary value of the work a select may do, against [`MOST_WORK`]'s
/// definition of a unit: `$[*]` over an array of n elements visits the
/// root, applies its selector to it, selects n nodes and says n paths of
/// one step, 2n + 2 units; with that bound it selects, with one unit less
/// it gives up, saying the bound.
#[test]
fn a_select_within_its_work_succeeds_and_one_unit_less_gives_up() {
    let document = json!([1, 2, 3, 4, 5]);
    let wildcard = query("$[*]");
    let within = wildcard.select_within(&document, 12);
    assert_eq!(within.map(|nodes| nodes.len()), Ok(5));
    assert_eq!(
        wildcard
            .select_within(&document, 11)
            .map(|nodes| nodes.len()),
        Err(Exceeded { most: 11 })
    );
}

/// Boundary value of [`MOST_WORK`] itself: a select does at most that much
/// work. A regexp's machine follows at least one state for each character
/// it reads, so `match` over more characters than the bound cannot finish
/// within it, and gives up with the bound; the same query over a text a
/// hundredth as long selects.
#[test]
fn a_select_gives_up_past_the_most_work_and_says_the_bound() {
    let length = usize::try_from(MOST_WORK).unwrap_or(usize::MAX) + 1;
    let query = query("$[?match(@, '(a|a)*b')]");
    let long = json!(["a".repeat(length)]);
    assert_eq!(
        query.select(&long).map(|nodes| nodes.len()),
        Err(Exceeded { most: MOST_WORK })
    );
    let short = json!(["a".repeat(length / 100)]);
    assert_eq!(query.select(&short).map(|nodes| nodes.len()), Ok(0));
}

/// The least work `query` selects from `document` within, by bisection:
/// the bound it selects with, one unit less giving up.
fn least_work(query: &Query, document: &Value) -> u64 {
    let (mut short, mut enough) = (0, 1_000_000);
    assert!(query.select_within(document, enough).is_ok());
    while short + 1 < enough {
        let middle = u64::midpoint(short, enough);
        if query.select_within(document, middle).is_ok() {
            enough = middle;
        } else {
            short = middle;
        }
    }
    enough
}

/// Equivalence partition of the kinds of work [`MOST_WORK`] defines, each
/// by a boundary value: the least bound a select succeeds with, found by
/// bisection, against the units the definition gives -- counted whole for
/// nodes visited, selectors applied and a path's steps, and, for the
/// kinds that grow with a value, as the difference between two documents
/// alike but for that value, so that a kind left uncounted fails its
/// assertion.
#[test]
fn every_kind_of_work_counts_against_the_bound() {
    // The root, then each of four nodes visited and the selector applied.
    let visited = query("$..[5]");
    assert_eq!(least_work(&visited, &json!([1, 2, 3])), 1 + 4 + 4);
    // The root, six selectors applied and six nodes selected, a path of
    // six steps.
    let leaf = query("$[0][0][0][0][0][0]");
    assert_eq!(least_work(&leaf, &json!([[[[[[1]]]]]])), 1 + 6 + 6 + 6);
    let between = |query: &Query, more: &Value, fewer: &Value| {
        least_work(query, more) - least_work(query, fewer)
    };
    // A path copies its member's name, a unit a byte.
    let member = query("$.*");
    assert_eq!(
        between(&member, &json!({"abcdefghij": 1}), &json!({"a": 1})),
        9
    );
    // Two strings are compared a byte of the shorter at a time, in a
    // comparison and within structured values; such values a pair of
    // members at a time.
    let compared = query("$[?@ == $[0]]");
    let strings = |length: usize| json!(["a".repeat(length), "a".repeat(length)]);
    assert_eq!(between(&compared, &strings(20), &strings(10)), 20);
    let nested = |length: usize| json!([["a".repeat(length)], ["a".repeat(length)]]);
    assert_eq!(between(&compared, &nested(20), &nested(10)), 20);
    assert_eq!(
        between(
            &compared,
            &json!([[1, 2, 3, 4], [1, 2, 3, 4]]),
            &json!([[1, 2, 3], [1, 2, 3]])
        ),
        2
    );
    // length() counts each character.
    let counted = query("$[?length(@) == 3]");
    assert_eq!(
        between(&counted, &json!(["a".repeat(52)]), &json!(["a".repeat(26)])),
        26
    );
    // A regexp the document holds: each of its instructions each time it
    // is matched -- here twice, ten more each -- and each character read.
    let found = query("$[?match(@, $.p)]");
    assert_eq!(
        between(
            &found,
            &json!({"p": "a{60}", "x": "b"}),
            &json!({"p": "a{50}", "x": "b"})
        ),
        20
    );
    // The same program written a character longer, read twice.
    assert_eq!(
        between(
            &found,
            &json!({"p": "a{05}", "x": "b"}),
            &json!({"p": "a{5}", "x": "b"})
        ),
        2
    );
}
