// SPDX-License-Identifier: Apache-2.0

//! Each keyword the checker holds, with draft 7's meaning, on a schema of
//! its own: a document that holds to it and one that does not, and what
//! the violation says. Then every way a schema is refused, each by the
//! error that names it. Last, where JSON Schema 2020-12 reads the same
//! keywords otherwise, each difference in both dialects.

use atomos_cyclonedx::{Error, Exhausted, Schema, Violation};
use atomos_json::{Value, json};

/// The schema `schema`, read alone.
fn schema(schema: &Value) -> Schema {
    atomos_cyclonedx::read(&schema.to_string(), &[])
        .unwrap_or_else(|error| panic!("{schema}: {}", atomos_error::said(&error)))
}

/// What `document` breaks of `schema`.
fn violations(schema: &Schema, document: &Value) -> Vec<Violation> {
    schema
        .violations(document)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Each violation of `document`, as its keyword and where in the document.
fn broken(of: &Value, document: &Value) -> Vec<(&'static str, String)> {
    let mut found: Vec<(&'static str, String)> = violations(&schema(of), document)
        .into_iter()
        .map(|violation| (violation.keyword, violation.instance))
        .collect();
    // An object's members are walked in the order its map keeps them,
    // which a feature of atomos-json's decides.
    found.sort();
    found
}

/// Whether `document` holds to `of`.
fn holds(of: &Value, document: &Value) -> bool {
    broken(of, document).is_empty()
}

/// The error reading `schema` alone ends in.
fn refused(schema: &Value) -> Error {
    atomos_cyclonedx::read(&schema.to_string(), &[])
        .map(|_| "read")
        .expect_err("refused")
}

#[test]
fn type_takes_one_name_or_several_and_an_integer_may_be_written_with_a_point() {
    assert!(holds(&json!({"type": "integer"}), &json!(1.0)));
    assert_eq!(
        broken(&json!({"type": "integer"}), &json!(1.5)),
        [("type", String::new())]
    );
    assert!(holds(&json!({"type": ["string", "null"]}), &json!(null)));
    let said = violations(&schema(&json!({"type": ["string", "null"]})), &json!(3));
    assert_eq!(said[0].said, "a number is not of the type string or null");
}

#[test]
fn enum_and_const_compare_values_as_json_schema_counts_equality() {
    assert!(holds(&json!({"enum": ["a", 1]}), &json!(1.0)));
    assert_eq!(
        broken(&json!({"enum": ["a", 1]}), &json!("b")),
        [("enum", String::new())]
    );
    assert!(holds(&json!({"const": {"k": [1]}}), &json!({"k": [1.0]})));
    assert_eq!(
        broken(&json!({"const": false}), &json!(true)),
        [("const", String::new())]
    );
}

#[test]
fn properties_and_additional_properties_reach_each_member_at_its_pointer() {
    let of = json!({
        "properties": {"a/b": {"type": "string"}, "c~d": {"type": "string"}},
        "additionalProperties": false
    });
    assert!(holds(&of, &json!({"a/b": "x"})));
    assert_eq!(
        broken(&of, &json!({"a/b": 1, "c~d": 2, "e": 3})),
        [
            ("false", "/e".to_owned()),
            ("type", "/a~1b".to_owned()),
            ("type", "/c~0d".to_owned())
        ]
    );
    assert!(holds(
        &json!({"additionalProperties": {"type": "integer"}}),
        &json!({"x": 1})
    ));
    assert!(
        holds(&of, &json!("not an object")),
        "properties assert nothing of another type"
    );
}

#[test]
fn required_names_every_property_that_is_missing() {
    let of = json!({"required": ["a", "b"]});
    assert!(holds(&of, &json!({"a": 1, "b": 2})));
    let said = violations(&schema(&of), &json!({}));
    assert_eq!(said.len(), 2);
    assert_eq!(said[1].said, "the property b is missing");
    assert!(holds(&of, &json!([])));
}

#[test]
fn items_min_items_and_unique_items_hold_an_array() {
    let of = json!({"items": {"type": "string"}, "minItems": 2, "uniqueItems": true});
    assert!(holds(&of, &json!(["a", "b"])));
    assert_eq!(broken(&of, &json!(["a", 1])), [("type", "/1".to_owned())]);
    assert_eq!(broken(&of, &json!(["a"])), [("minItems", String::new())]);
    let said = violations(&schema(&of), &json!(["a", "b", "a"]));
    assert_eq!(said[0].said, "items 0 and 2 are equal");
    let unique = json!({"uniqueItems": true});
    let said = violations(
        &schema(&unique),
        &json!([{"b": [2, "x"], "a": 1}, 3, 2.0, {"a": 1.0, "b": [2.0, "x"]}, 2, 3]),
    );
    assert_eq!(said.len(), 1, "one violation however many pairs");
    assert_eq!(
        said[0].said, "items 0 and 3 are equal",
        "the first pair by places"
    );
    assert!(holds(
        &unique,
        &json!([null, false, 0, "", [], {}, true, [0], {"a": 0}])
    ));
    assert!(holds(&json!({"uniqueItems": false}), &json!([1, 1])));
    let whole = json!({"minItems": 2.0, "maxLength": 1.0});
    assert!(holds(&whole, &json!([1, 2])), "a count may be written 2.0");
    assert_eq!(broken(&whole, &json!([1])), [("minItems", String::new())]);
    assert_eq!(broken(&whole, &json!("ab")), [("maxLength", String::new())]);
    assert!(holds(&of, &json!({"not": "an array"})));
}

#[test]
fn lengths_count_characters_and_a_pattern_is_found_anywhere() {
    let of = json!({"minLength": 2, "maxLength": 3});
    assert!(
        holds(&of, &json!("\u{e9}\u{e9}")),
        "two characters, four bytes"
    );
    assert_eq!(broken(&of, &json!("a")), [("minLength", String::new())]);
    assert_eq!(broken(&of, &json!("abcd")), [("maxLength", String::new())]);
    assert!(holds(&json!({"pattern": "b"}), &json!("abc")));
    let said = violations(&schema(&json!({"pattern": "^b"})), &json!("abc"));
    assert_eq!(said[0].said, "\"abc\" does not match ^b");
    assert!(holds(&of, &json!(1)));
}

#[test]
fn minimum_and_maximum_are_inclusive_and_exact() {
    let of = json!({"minimum": 0, "maximum": 1.5});
    assert!(holds(&of, &json!(0)));
    assert!(holds(&of, &json!(1.5)));
    assert_eq!(broken(&of, &json!(-0.5)), [("minimum", String::new())]);
    assert_eq!(broken(&of, &json!(2)), [("maximum", String::new())]);
    assert!(holds(&of, &json!("2")));
}

#[test]
fn a_format_asserts_on_a_string_and_on_nothing_else() {
    let of = json!({"format": "date-time"});
    assert!(holds(&of, &json!("2026-12-20T07:00:00Z")));
    let said = violations(&schema(&of), &json!("yesterday"));
    assert_eq!(said[0].said, "\"yesterday\" is no date-time");
    assert!(holds(&of, &json!(20_261_220)));
}

/// Requirement: a document of others is not refused for a host atomos
/// would not ask; the string is taken as text and named as not judged (the
/// coordinator, 2026-12-29). Technique: partition, a format alone and one
/// inside a combination, a host only atomos-uri refuses and one RFC 3986
/// refuses too. Oracle: RFC 3986 section 3.2.2.
#[test]
fn a_uri_whose_host_atomos_would_not_ask_is_named_and_not_refused() {
    let of = json!({
        "properties": {
            "a": {"format": "uri"},
            "b": {"anyOf": [{"format": "uri"}, {"type": "null"}]},
            "c": {"format": "uri"}
        }
    });
    let checked = schema(&of)
        .checked(&json!({"a": "http://127.1/", "b": "http://a!b/", "c": "http://h/"}))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(checked.violations, []);
    let unjudged: Vec<(&str, &str)> = checked
        .unjudged
        .iter()
        .map(|unjudged| (unjudged.instance.as_str(), unjudged.said.as_str()))
        .collect();
    assert_eq!(
        unjudged,
        [
            (
                "/a",
                "\"http://127.1/\" is taken as a uri and not judged: the host \"127.1\" ends \
                 in a number and is no IPv4 address written as four decimal numbers without \
                 leading zeros, at byte 7"
            ),
            (
                "/b",
                "\"http://a!b/\" is taken as a uri and not judged: the host's name holds `!`, \
                 where only letters, digits, `-` and `_` stand, at byte 8"
            ),
        ]
    );
    assert_eq!(
        broken(&of, &json!({"a": "http://exa mple.org/"})),
        [("format", "/a".to_owned())]
    );
}

#[test]
fn the_combinations_mean_what_draft_7_says() {
    let all = json!({"allOf": [{"type": "integer"}, {"minimum": 3}]});
    assert!(holds(&all, &json!(4)));
    assert_eq!(broken(&all, &json!(2)), [("minimum", String::new())]);
    let any = json!({"anyOf": [{"type": "string"}, {"type": "null"}]});
    assert!(holds(&any, &json!(null)));
    let said = violations(&schema(&any), &json!(1));
    assert_eq!(said[0].said, "a number holds to none of the 2 schemas");
    let one = json!({"oneOf": [{"type": "integer"}, {"minimum": 2}]});
    assert!(holds(&one, &json!(1)));
    assert!(holds(&one, &json!(2.5)));
    let said = violations(&schema(&one), &json!(3));
    assert_eq!(
        said[0].said,
        "a number holds to 2 of the 2 schemas, not to exactly one"
    );
    let not = json!({"not": {"required": ["a"]}});
    assert!(holds(&not, &json!({})));
    let said = violations(&schema(&not), &json!({"a": 1}));
    assert_eq!(said[0].said, "an object holds to a schema it must not");
}

#[test]
fn if_chooses_then_or_else_and_either_may_be_left_out() {
    let of = json!({
        "if": {"properties": {"kind": {"const": "a"}}},
        "then": {"required": ["x"]},
        "else": {"required": ["y"]}
    });
    assert!(holds(&of, &json!({"kind": "a", "x": 1})));
    assert_eq!(
        broken(&of, &json!({"kind": "a"})),
        [("required", String::new())]
    );
    assert!(holds(&of, &json!({"kind": "b", "y": 1})));
    assert_eq!(
        broken(&of, &json!({"kind": "b"})),
        [("required", String::new())]
    );
    let without_else = json!({"if": {"const": 1}, "then": false});
    assert!(holds(&without_else, &json!(2)));
    assert_eq!(broken(&without_else, &json!(1)), [("false", String::new())]);
    assert!(
        holds(&json!({"then": false, "else": false}), &json!(1)),
        "no if, no effect"
    );
}

#[test]
fn a_reference_replaces_every_keyword_beside_it_as_draft_7_has_it() {
    let of = json!({
        "definitions": {"name": {"type": "string"}},
        "properties": {"a": {"$ref": "#/definitions/name", "type": "integer"}}
    });
    assert!(holds(&of, &json!({"a": "x"})));
    let said = violations(&schema(&of), &json!({"a": 1}));
    assert_eq!(said[0].schema, "#/definitions/name");
}

#[test]
fn a_reference_finds_another_document_by_its_identifier() {
    let root = json!({
        "$schema": "http://json-schema.org/draft-07/schema#",
        "$id": "http://example.org/schema/root.json",
        "properties": {
            "a": {"$ref": "other.json#/definitions/x"},
            "b": {"$ref": "http://example.org/schema/other.json"},
            "c": {"$ref": "#/properties/a"},
            "d": {"$ref": "other.json#/definitions/x~1y"},
            "e": {"$ref": "other.json#/definitions/%78"}
        }
    });
    let other = json!({
        "$id": "http://example.org/schema/other.json#",
        "type": "object",
        "definitions": {"x": {"type": "string"}, "x/y": {"const": 1}}
    });
    let schema = atomos_cyclonedx::read(&root.to_string(), &[&other.to_string()])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        violations(
            &schema,
            &json!({"a": "s", "b": {}, "c": "t", "d": 1, "e": "u"})
        ),
        []
    );
    let mut said = violations(&schema, &json!({"a": 1, "b": 2, "c": 3, "d": 2, "e": 4}));
    said.sort_by(|left, right| left.instance.cmp(&right.instance));
    assert_eq!(said.len(), 5, "{said:?}");
    assert_eq!(
        said[0].schema,
        "http://example.org/schema/other.json#/definitions/x"
    );
    assert_eq!(
        said[0].to_string(),
        "/a: a number is not of the type string (type at \
         http://example.org/schema/other.json#/definitions/x)"
    );
}

#[test]
fn a_reference_into_a_place_no_keyword_reads_is_read_as_a_schema_there() {
    let of = json!({"$ref": "#/examples/0", "examples": [{"type": "string"}]});
    assert!(holds(&of, &json!("x")));
    assert_eq!(broken(&of, &json!(1)), [("type", String::new())]);
}

#[test]
fn a_reference_to_a_place_whose_part_was_read_first_reuses_that_part() {
    // `q` names a schema inside `p`'s target, and is resolved first: `p`'s
    // target then reads its property's schema as the one already read.
    let of = json!({
        "examples": [{"properties": {"x": {"type": "string"}}}],
        "properties": {
            "p": {"$ref": "#/examples/0"},
            "q": {"$ref": "#/examples/0/properties/x"}
        }
    });
    assert!(holds(&of, &json!({"p": {"x": "s"}, "q": "t"})));
    assert_eq!(
        broken(&of, &json!({"p": {"x": 1}, "q": 2})),
        [("type", "/p/x".to_owned()), ("type", "/q".to_owned())]
    );
}

#[test]
fn the_schema_false_admits_nothing_and_true_everything() {
    let said = violations(&schema(&json!(false)), &json!(1));
    assert_eq!(
        said[0].to_string(),
        "the document: the schema admits nothing here (false at #)"
    );
    assert!(holds(&json!(true), &json!({"any": "thing"})));
}

/// The fuzz target's shape: one input that is a schema and is held to
/// itself. An `anyOf` of two branches at each of `levels` levels of
/// `examples`, each matching a string of `length` characters to
/// `(a|b){length}` -- found only at the string's end -- before it
/// descends, and failing only at the bottom, where the number is no object.
fn fan_out(levels: usize, length: usize) -> Value {
    let branch = json!({
        "properties": {
            "a": {"pattern": format!("(a|b){{{length}}}")},
            "b": {"$ref": "#/definitions/n"}
        },
        "type": "object"
    });
    let mut nested = json!(1);
    for _ in 0..levels {
        nested = json!({"a": "a".repeat(length), "b": nested});
    }
    json!({
        "definitions": {"n": {"anyOf": [branch, branch]}},
        "properties": {"examples": {"$ref": "#/definitions/n"}},
        "examples": nested
    })
}

#[test]
fn a_fan_out_onto_a_long_pattern_ends_within_its_budget() {
    // Twenty levels, strings of 600 characters, a pattern of some 2,400
    // instructions: the machine's places are made once for the check, and
    // each string's bytes and each place reached are steps, so the work
    // ends at the budget rather than long after it (a match once zeroed two
    // lists as long as its program, unpaid; a step is some 25 nanoseconds
    // built for release).
    let document = fan_out(20, 600);
    let read = atomos_cyclonedx::read(&document.to_string(), &[])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let checked = read.violations(&document).map(|_| "checked");
    assert_eq!(
        checked,
        Err(Exhausted {
            steps: atomos_cyclonedx::budget(&document)
        })
    );
}

#[test]
fn the_fuzz_target_s_fan_out_seed_is_that_shape_small() {
    // The seed is checked whole and quickly -- AFL refuses a seed that
    // takes a second -- and ends in the violation at the bottom.
    let text =
        include_str!("../../../fuzz/corpus/read_json_schema/fan-out-onto-a-long-pattern.json");
    let document: Value = atomos_json::from_str(text)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(document, fan_out(6, 60));
    assert_eq!(
        broken(&document, &document),
        [("anyOf", "/examples".to_owned())]
    );
}

#[test]
fn a_check_whose_work_would_grow_past_the_budget_ends_and_says_so() {
    // Two branches at each level, each descending into the same member
    // and failing only at the bottom, where the number is no object:
    // twice the work at every level of the document, however early a
    // branch stops at its first violation.
    let branch = json!({"properties": {"a": {"$ref": "#"}}, "type": "object"});
    let of = json!({"anyOf": [branch, branch]});
    let mut deep = json!(1);
    for _ in 0..40 {
        deep = json!({"a": deep});
    }
    let exhausted = schema(&of)
        .violations(&deep)
        .map(|_| "checked")
        .expect_err("exhausted");
    assert_eq!(
        exhausted,
        Exhausted {
            steps: atomos_cyclonedx::BUDGET
        },
        "41 values ask for fewer steps than the least budget"
    );
    assert_eq!(
        exhausted.to_string(),
        format!(
            "the document could not be checked within {} steps of the schema",
            atomos_cyclonedx::BUDGET
        )
    );
}

#[test]
fn every_keyword_this_checker_does_not_hold_is_refused_where_it_stands() {
    for keyword in [
        "patternProperties",
        "exclusiveMinimum",
        "multipleOf",
        "dependencies",
        "contains",
        "x-anything",
    ] {
        let error = refused(&json!({"definitions": {"unused": {keyword: 1}}}));
        assert!(
            matches!(&error, Error::Keyword { keyword: found, at } if found == keyword && at == "#/definitions/unused"),
            "{}",
            atomos_error::said(&error)
        );
    }
    assert_eq!(
        refused(&json!({"items": [true]})).to_string(),
        "# holds the keyword items as a list of schemas, which this checker does not hold in \
         the document's dialect"
    );
    assert!(matches!(
        refused(&json!({"properties": {"a": {"$id": "x"}}})),
        Error::Keyword { keyword, .. } if keyword == "$id below a document's root"
    ));
}

#[test]
fn a_value_draft_7_does_not_take_is_refused_by_its_keyword() {
    for (schema, keyword, expected) in [
        (json!(1), "a schema", "an object or a boolean"),
        (json!({"type": "float"}), "type", "a type's name"),
        (json!({"type": ["string", 1]}), "type", "types' names"),
        (
            json!({"type": []}),
            "type",
            "a type's name or a list of them",
        ),
        (json!({"enum": []}), "enum", "a list of values"),
        (
            json!({"properties": []}),
            "properties",
            "an object of schemas",
        ),
        (
            json!({"definitions": 1}),
            "definitions",
            "an object of schemas",
        ),
        (json!({"required": [1]}), "required", "a list of names"),
        (json!({"minItems": -1}), "minItems", "a count"),
        (json!({"uniqueItems": 1}), "uniqueItems", "a boolean"),
        (json!({"minLength": 1.5}), "minLength", "a count"),
        (json!({"minLength": -2.0}), "minLength", "a count"),
        (json!({"minLength": 1e20}), "minLength", "a count"),
        (json!({"maxLength": "1"}), "maxLength", "a count"),
        (json!({"pattern": 1}), "pattern", "a string"),
        (json!({"minimum": "0"}), "minimum", "a number"),
        (json!({"maximum": null}), "maximum", "a number"),
        (json!({"format": 1}), "format", "a string"),
        (json!({"allOf": []}), "allOf", "a list of schemas"),
        (json!({"$ref": 1}), "$ref", "a string"),
        (json!({"$id": 1}), "$id", "a string"),
    ] {
        let error = refused(&schema);
        assert!(
            matches!(&error, Error::Value { keyword: found, expected: wanted, .. } if found == keyword && *wanted == expected),
            "{schema}: {}",
            atomos_error::said(&error)
        );
    }
    assert_eq!(
        refused(&json!({"uniqueItems": 1})).to_string(),
        "# gives uniqueItems a value JSON Schema does not take: a boolean"
    );
}

/// Verifies: REQ-DOCUMENT-3. Technique: partition. Oracle: specification.
#[test]
fn a_document_of_another_dialect_or_that_cannot_be_found_is_refused() {
    let error = atomos_cyclonedx::read("{", &[])
        .map(|_| "read")
        .expect_err("no JSON");
    assert_eq!(error.to_string(), "schema document 1 is no JSON");
    for (schema, found) in [
        (
            json!({"$schema": "http://json-schema.org/draft-04/schema#"}),
            "\"http://json-schema.org/draft-04/schema#\"",
        ),
        (
            json!({"$schema": "https://json-schema.org/draft/2019-09/schema"}),
            "\"https://json-schema.org/draft/2019-09/schema\"",
        ),
        (json!({"$schema": 7}), "7"),
    ] {
        assert_eq!(
            refused(&schema).to_string(),
            format!("# names the meta-schema {found}, neither JSON Schema draft 7's nor 2020-12's")
        );
    }
    let other = json!({"$id": "urn:other", "$schema": "urn:no-dialect"}).to_string();
    assert!(matches!(
        atomos_cyclonedx::read("{}", &[&other]).map(|_| "read"),
        Err(Error::Draft { at, .. }) if at == "urn:other#"
    ));
    assert_eq!(
        refused(
            &json!({"properties": {"a": {"$schema": "http://json-schema.org/draft-07/schema#"}}})
        )
        .to_string(),
        "#/properties/a holds the keyword $schema below a document's root, which this checker \
         does not hold in the document's dialect"
    );
    let error = atomos_cyclonedx::read("{}", &["{}"])
        .map(|_| "read")
        .expect_err("unidentified");
    assert_eq!(
        error.to_string(),
        "schema document 2 has no $id, so no reference can find it"
    );
    let twice = json!({"$id": "urn:x"}).to_string();
    let error = atomos_cyclonedx::read(&twice, &[&twice])
        .map(|_| "read")
        .expect_err("twice");
    assert_eq!(error.to_string(), "two schema documents are urn:x");
    assert_eq!(
        refused(&json!({"format": "regex"})).to_string(),
        "# names the format regex, which this checker does not hold"
    );
    assert_eq!(
        refused(&json!({"pattern": "(?=a)"})).to_string(),
        "# holds the pattern (?=a), refused: a lookaround or named group, which this reader \
         does not hold at character 1"
    );
}

#[test]
fn a_percent_encoding_is_two_hexadecimal_digits_and_nothing_else() {
    let of = |reference: &str| {
        json!({
            "definitions": {"\u{1}": {"type": "string"}},
            "properties": {"p": {"$ref": reference}}
        })
    };
    assert_eq!(
        broken(&of("#/definitions/%01"), &json!({"p": 1})),
        [("type", "/p".to_owned())]
    );
    let error = refused(&of("#/definitions/%+1"));
    assert_eq!(
        error.to_string(),
        "#/properties/p refers to #/definitions/%+1, which is no schema of the documents"
    );
}

#[test]
fn a_reference_that_names_nothing_is_refused_with_where_it_stands() {
    for reference in [
        "#/definitions/missing",
        "#anchor",
        "#/a%zz",
        "#/a%ff",
        "other.json",
        "/rooted.json",
        "../up.json",
        "?query",
        "urn:elsewhere",
    ] {
        let error = refused(&json!({"properties": {"p": {"$ref": reference}}}));
        assert_eq!(
            error.to_string(),
            format!("#/properties/p refers to {reference}, which is no schema of the documents"),
        );
    }
    assert!(matches!(
        refused(&json!({"$ref": "#/examples/0", "examples": [{"bad keyword": 1}]})),
        Error::Keyword { .. }
    ));
}

#[test]
fn schemas_that_apply_each_other_in_place_for_ever_or_too_deep_are_refused() {
    assert_eq!(
        refused(&json!({"$ref": "#"})).to_string(),
        "# applies itself in place, through $ref or a combination"
    );
    assert!(matches!(
        refused(
            &json!({"definitions": {"a": {"allOf": [{"$ref": "#/definitions/b"}]}, "b": {"not": {"$ref": "#/definitions/a"}}}})
        ),
        Error::Cycle { .. }
    ));
    assert!(matches!(
        refused(&json!({"if": {"$ref": "#"}})),
        Error::Cycle { .. }
    ));
    let mut deep = json!({"type": "string"});
    for _ in 0..=atomos_cyclonedx::DEPTH {
        deep = json!({"allOf": [deep]});
    }
    assert_eq!(
        refused(&deep).to_string(),
        format!(
            "#/allOf/0 begins a chain of more than {} schemas applied in place",
            atomos_cyclonedx::DEPTH
        )
    );
    let mut fine = json!({"type": "string"});
    for _ in 1..atomos_cyclonedx::DEPTH {
        fine = json!({"allOf": [fine]});
    }
    assert!(
        holds(&fine, &json!("x")),
        "a chain of the bound itself is read"
    );
}

/// The meta-schema of JSON Schema draft 7, as a document names it.
const DRAFT_7: &str = "http://json-schema.org/draft-07/schema#";

/// The meta-schema of JSON Schema 2020-12, as a document names it.
const DRAFT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";

/// `schema` with a `$schema` that names 2020-12.
fn in_2020_12(mut schema: Value) -> Value {
    if let Value::Object(keywords) = &mut schema {
        keywords.insert("$schema".to_owned(), json!(DRAFT_2020_12));
    }
    schema
}

/// Verifies: REQ-DOCUMENT-3. Technique: partition. Oracle: specification.
#[test]
fn a_2020_12_schema_keeps_its_definitions_under_defs_and_a_reference_reaches_them() {
    let of = in_2020_12(json!({
        "$defs": {"name": {"type": "string", "minLength": 1}},
        "type": "object",
        "properties": {"a": {"$ref": "#/$defs/name"}},
        "required": ["a"],
        "additionalProperties": false
    }));
    assert!(holds(&of, &json!({"a": "x"})));
    assert_eq!(
        broken(&of, &json!({"a": "", "b": 1})),
        [("false", "/b".to_owned()), ("minLength", "/a".to_owned())]
    );
    let said = violations(&schema(&of), &json!({"a": 1}));
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0].schema, "#/$defs/name");
    assert_eq!(said[0].said, "a number is not of the type string");
    assert_eq!(broken(&of, &json!({})), [("required", String::new())]);
    assert!(matches!(
        refused(&in_2020_12(json!({"$defs": 1}))),
        Error::Value { keyword, expected: "an object of schemas", .. } if keyword == "$defs"
    ));
}

/// Verifies: REQ-DOCUMENT-3. Technique: partition. Oracle: specification.
#[test]
fn the_annotations_are_read_and_passed_over_in_2020_12() {
    let of = in_2020_12(json!({
        "$comment": "c",
        "title": "t",
        "description": "d",
        "default": 1,
        "examples": [1],
        "deprecated": true,
        "type": "integer"
    }));
    assert!(holds(&of, &json!(2)));
    assert_eq!(broken(&of, &json!("2")), [("type", String::new())]);
}

/// Verifies: REQ-DOCUMENT-3. Technique: partition. Oracle: specification.
#[test]
fn definitions_in_2020_12_and_defs_in_draft_7_are_refused_as_words_the_dialect_does_not_know() {
    assert_eq!(
        refused(&in_2020_12(
            json!({"definitions": {"name": {"type": "string"}}})
        ))
        .to_string(),
        "# holds the keyword definitions, which this checker does not hold in the document's \
         dialect"
    );
    assert!(matches!(
        refused(&json!({"$defs": {"name": {"type": "string"}}})),
        Error::Keyword { keyword, at } if keyword == "$defs" && at == "#"
    ));
}

/// Verifies: REQ-DOCUMENT-3. Technique: partition. Oracle: specification.
#[test]
fn a_reference_in_2020_12_applies_beside_the_keywords_next_to_it() {
    let of = in_2020_12(json!({
        "$defs": {"name": {"type": "string"}},
        "properties": {"a": {"$ref": "#/$defs/name", "maxLength": 2}}
    }));
    assert!(holds(&of, &json!({"a": "xy"})));
    assert_eq!(
        broken(&of, &json!({"a": "xyz"})),
        [("maxLength", "/a".to_owned())]
    );
    assert_eq!(broken(&of, &json!({"a": 1})), [("type", "/a".to_owned())]);
    // Draft 7 passes over the same keyword beside its `$ref`.
    let draft_7 = json!({
        "definitions": {"name": {"type": "string"}},
        "properties": {"a": {"$ref": "#/definitions/name", "maxLength": 2}}
    });
    assert!(holds(&draft_7, &json!({"a": "xyz"})));
    assert!(matches!(
        refused(&in_2020_12(json!({"$ref": "#", "type": "string"}))),
        Error::Cycle { .. }
    ));
}

/// Verifies: REQ-DOCUMENT-3. Technique: partition. Oracle: specification.
#[test]
fn a_document_that_names_no_dialect_is_read_in_the_first_document_s() {
    let root = in_2020_12(json!({
        "$id": "http://example.org/schema/root.json",
        "properties": {
            "a": {"$ref": "other.json#/$defs/x"},
            "b": {"$ref": "old.json#/definitions/x"}
        }
    }));
    let other = json!({
        "$id": "http://example.org/schema/other.json",
        "$defs": {"x": {"type": "string"}}
    });
    // A document that names draft 7 is read in draft 7 beside a 2020-12
    // one: its `$ref` passes over the `maxLength` beside it.
    let old = json!({
        "$id": "http://example.org/schema/old.json",
        "$schema": DRAFT_7,
        "definitions": {
            "x": {"$ref": "#/definitions/y", "maxLength": 1},
            "y": {"type": "string"}
        }
    });
    let (other, old) = (other.to_string(), old.to_string());
    let schema = atomos_cyclonedx::read(&root.to_string(), &[&other, &old])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(violations(&schema, &json!({"a": "s", "b": "long"})), []);
    let said = violations(&schema, &json!({"a": 1}));
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(
        said[0].schema,
        "http://example.org/schema/other.json#/$defs/x"
    );
    // The same document beside a first that names no dialect is read in
    // draft 7, which does not know `$defs`.
    let draft_7_root = json!({
        "$id": "http://example.org/schema/root.json",
        "properties": {"a": {"$ref": "other.json#/$defs/x"}}
    });
    assert!(matches!(
        atomos_cyclonedx::read(&draft_7_root.to_string(), &[&other]).map(|_| "read"),
        Err(Error::Keyword { keyword, at })
            if keyword == "$defs" && at == "http://example.org/schema/other.json#"
    ));
}

/// Verifies: REQ-DOCUMENT-3. Technique: partition. Oracle: specification.
#[test]
fn the_list_form_of_items_is_refused_in_both_dialects_and_one_schema_read_in_both() {
    for of in [
        json!({"items": [true]}),
        in_2020_12(json!({"items": [true]})),
    ] {
        assert!(
            matches!(
                &refused(&of),
                Error::Keyword { keyword, .. } if keyword == "items as a list of schemas"
            ),
            "{of}"
        );
    }
    let of = in_2020_12(json!({"items": {"type": "string"}}));
    assert!(holds(&of, &json!(["a", "b"])));
    assert_eq!(broken(&of, &json!(["a", 1])), [("type", "/1".to_owned())]);
}

/// Verifies: REQ-DOCUMENT-3. Technique: partition. Oracle: specification.
#[test]
fn a_format_is_refused_in_2020_12_where_it_would_only_annotate() {
    assert_eq!(
        refused(&in_2020_12(
            json!({"properties": {"day": {"format": "date"}}})
        ))
        .to_string(),
        "#/properties/day holds the keyword format as 2020-12's annotation, which this checker \
         does not hold in the document's dialect"
    );
    // Draft 7 asserts the same format.
    assert_eq!(
        broken(&json!({"format": "date"}), &json!("yesterday")),
        [("format", String::new())]
    );
}

/// Verifies: REQ-DOCUMENT-3. Technique: partition. Oracle: specification.
#[test]
fn every_keyword_2020_12_adds_is_refused_where_it_stands() {
    for keyword in [
        "$anchor",
        "$dynamicAnchor",
        "$dynamicRef",
        "$vocabulary",
        "prefixItems",
        "unevaluatedItems",
        "unevaluatedProperties",
        "dependentRequired",
        "dependentSchemas",
        "x-anything",
    ] {
        let error = refused(&in_2020_12(json!({"$defs": {"unused": {keyword: 1}}})));
        assert!(
            matches!(&error, Error::Keyword { keyword: found, at } if found == keyword && at == "#/$defs/unused"),
            "{}",
            atomos_error::said(&error)
        );
    }
}
