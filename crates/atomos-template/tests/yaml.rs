// SPDX-License-Identifier: Apache-2.0

//! A configuration's values, printed as one value each (Q-101).
//!
//! The oracle is the reader the configuration is read with (decision 0126):
//! whatever a value holds, the YAML that comes out reads back as that value,
//! in the place the template put it, and as nothing else. A value that cannot
//! be held where it is printed is refused, never let through as something it
//! was not.

use std::collections::BTreeMap;

use atomos_template::{Context, Error, Value, render_yaml};
use proptest::prelude::*;

fn rendered_yaml(template: &str, context: &Context) -> String {
    render_yaml("a.yaml", template, context)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

fn refused(template: &str, context: &Context) -> String {
    match render_yaml("a.yaml", template, context) {
        Ok(text) => panic!("{template:?} rendered to {text:?}"),
        Err(error) => error.to_string(),
    }
}

fn read<T: serde::de::DeserializeOwned>(text: &str) -> T {
    atomos_yaml::read(text)
        .unwrap_or_else(|error| panic!("{text:?}: {}", atomos_error::said(&error)))
}

fn with(value: &str) -> Context {
    Context::new().with("v", value)
}

// --- the examples Q-101 was asked about --------------------------------

#[test]
fn a_file_that_holds_yaml_stays_one_value() {
    let context = with("2.4.1\nssh:\n  port: 22");
    let text = rendered_yaml("description: {{ v }}\n", &context);
    let read: BTreeMap<String, String> = read(&text);
    assert_eq!(read.len(), 1, "no `ssh` block: {text}");
    assert_eq!(read["description"], "2.4.1\nssh:\n  port: 22");
}

#[test]
fn a_value_with_a_comma_in_a_list_is_one_entry() {
    let text = rendered_yaml("packages: [{{ v }}]\n", &with("nginx, openssh-server"));
    let read: BTreeMap<String, Vec<String>> = read(&text);
    assert_eq!(read["packages"], ["nginx, openssh-server"]);
}

// --- each place -----------------------------------------------------------

#[test]
fn every_kind_of_value_is_one_value_where_a_value_goes() {
    let context = Context::new()
        .with("text", "true")
        .with("number", 7)
        .with("decimal", 1.5)
        .with("truth", false)
        .with("list", Value::List(vec!["a".into(), 2.into()]))
        .with(
            "table",
            Value::Table(BTreeMap::from([("k".to_owned(), Value::from("v"))])),
        );
    assert_eq!(
        rendered_yaml(
            "a: {{ text }}\nb: {{ number }}\nc: {{ decimal }}\nd: {{ truth }}\n\
             e: {{ list }}\nf: {{ table }}\ng: {{ none }}\nh: {{ 'x' if false }}\n",
            &context
        ),
        // The text `true` stays text, the truth is YAML's `false` rather than
        // Jinja's `False`, and an `if` with no `else` prints nothing at all.
        "a: \"true\"\nb: 7\nc: 1.5\nd: false\ne: [\"a\", 2]\nf: {\"k\": \"v\"}\ng: null\nh: \n"
    );
}

#[test]
fn a_float_that_is_no_finite_number_is_refused() {
    // atomos's YAML has no spelling for one (decision 0126): `.inf` is text
    // to it, and a configuration that printed one would read another value
    // than the template meant.
    for number in ["'nan'|float", "'inf'|float", "'-inf'|float"] {
        let said = refused(&format!("a: {{{{ {number} }}}}\n"), &Context::new());
        assert!(
            said.contains(
                "a number that is no finite one -- not a number, or an infinity -- which a \
                 configuration has no spelling for"
            ),
            "{number}: {said}"
        );
    }
}

#[test]
fn inside_quotes_a_value_is_part_of_the_text_around_it() {
    let context = Context::new()
        .with("release", "2.4\"1")
        .with("revision", "it's");
    let text = rendered_yaml(
        "a: \"gateway {{ release }}\"\nb: 'at {{ revision }}'\n",
        &context,
    );
    let read: BTreeMap<String, String> = read(&text);
    assert_eq!(read["a"], "gateway 2.4\"1");
    assert_eq!(read["b"], "at it's");
}

#[test]
fn inside_double_quotes_tabs_returns_and_spaces_at_the_edge_are_kept() {
    // Tabs and returns escaped, and spaces at the edge kept as they are:
    // quotes on one line fold nothing away.
    let context = Context::new()
        .with("edge", " \tpadded\t ")
        .with("controls", "a\tb\rc");
    let text = rendered_yaml("a: \"{{ edge }}\"\nb: \"{{ controls }}\"\n", &context);
    let read: BTreeMap<String, String> = read(&text);
    assert_eq!(read["a"], " \tpadded\t ");
    assert_eq!(read["b"], "a\tb\rc");
}

#[test]
fn a_loop_writes_lines_and_each_value_is_placed_by_its_own() {
    let admins = Value::List(vec![
        Value::Table(BTreeMap::from([
            ("name".to_owned(), Value::from("ada")),
            ("shell".to_owned(), Value::from("/bin/sh # not a comment")),
        ])),
        Value::Table(BTreeMap::from([
            ("name".to_owned(), Value::from("bob: admin")),
            ("shell".to_owned(), Value::from("/bin/bash")),
        ])),
    ]);
    let text = rendered_yaml(
        "users:\n{%- for admin in admins %}\n  - name: {{ admin.name }}\n    shell: {{ admin.shell }}\n{%- endfor %}\n",
        &Context::new().with("admins", admins),
    );
    let read: BTreeMap<String, Vec<BTreeMap<String, String>>> = read(&text);
    assert_eq!(read["users"][0]["shell"], "/bin/sh # not a comment");
    assert_eq!(read["users"][1]["name"], "bob: admin");
}

#[test]
fn a_value_of_several_lines_in_a_block_stays_in_it_before_the_next_key() {
    // The block ends where a line is no more indented than its key; the
    // value's lines take the block's indentation, not that line's.
    let text = rendered_yaml("run: |\n  echo {{ v }}\nnext: 1\n", &with("a\nb: c"));
    let read: BTreeMap<String, serde_json::Value> = read(&text);
    assert_eq!(read["run"], "echo a\nb: c\n");
    assert_eq!(read["next"], 1);
}

// --- what a block makes ------------------------------------------

#[test]
fn a_filter_block_makes_text_and_its_text_is_one_value() {
    let text = rendered_yaml(
        "host: {% filter lower %}{{ v }}.Example.org{% endfilter %}\n",
        &with("WEB"),
    );
    assert_eq!(text, "host: \"web.example.org\"\n");
}

#[test]
fn a_set_block_holds_what_jinja_prints_and_a_test_on_it_sees_that() {
    let template = "{% set greeting %}hi {{ v }}{% endset %}\
                    a: {{ greeting }}\nb: {{ 'yes' if greeting == 'hi bob' else 'no' }}\n";
    assert_eq!(
        rendered_yaml(template, &with("bob")),
        "a: \"hi bob\"\nb: \"yes\"\n"
    );
}

#[test]
fn an_empty_value_is_empty_text_wherever_it_goes() {
    // Where a value goes, an empty one is `""`, not YAML's nothing.
    assert_eq!(rendered_yaml("a: {{ v }}\n", &with("")), "a: \"\"\n");
    assert_eq!(
        rendered_yaml("a: [x, {{ v }}]\n", &with("")),
        "a: [x, \"\"]\n"
    );
    // Inside a block it is nothing -- and a test on it sees nothing too, which
    // is why the render it was looked for in is thrown away.
    let template = "{% set e %}{{ v }}{% endset %}{% set f %}{{ v }}{% endset %}\
                    a: {{ 'empty' if not e else 'not' }}\nb: \"{{ f }}{{ v }}\"\n";
    assert_eq!(
        rendered_yaml(template, &with("")),
        "a: \"empty\"\nb: \"\"\n"
    );
}

#[test]
fn the_renders_that_find_empty_values_share_one_bound_on_the_work() {
    // Each empty value in a capture is found by rendering again up to it, so a
    // loop of them is as many renders as turns: hundreds are an instant, and
    // a hundred thousand end at the bound -- once, not once for each render.
    let template = |turns: usize| {
        format!(
            "{{% for i in range({turns}) %}}{{% set x %}}{{{{ v }}}}{{% endset %}}{{% endfor %}}\
             k: {{{{ v }}}}\n"
        )
    };
    assert_eq!(rendered_yaml(&template(300), &with("")), "k: \"\"\n");
    let said = refused(&template(100_000), &with(""));
    assert!(said.starts_with("a.yaml:1:"), "{said}");
    assert!(said.contains("the whole bound on the work"), "{said}");
    assert!(
        said.contains("{% if v %}"),
        "and what to write instead: {said}"
    );
}

// --- refusals, at the value's place in the template ---------------------------

#[test]
fn a_value_against_text_is_refused_at_its_place_in_the_template() {
    let said = refused("a: 1\nname: gw-{{ v }}\n", &with("x"));
    assert!(said.starts_with("a.yaml:2:"), "{said}");
    assert!(said.contains("against unquoted text"), "{said}");
    assert!(said.contains("\"gw-{{ site }}\""), "what to write: {said}");

    // In a loop, at the line of the template rather than the line it wrote.
    let said = refused(
        "{% for x in [1, 2, 3] %}\nk{{ x }}: gw-{{ v }}\n{% endfor %}",
        &with("x"),
    );
    assert!(said.starts_with("a.yaml:2:"), "{said}");
}

#[test]
fn a_value_that_cannot_be_held_where_it_is_is_refused() {
    let said = refused("a: 'x {{ v }}'\n", &with("two\nlines"));
    assert!(said.contains("inside single quotes"), "{said}");
    let said = refused(
        "a: \"{{ v }}\"\n",
        &Context::new().with("v", Value::List(vec![])),
    );
    assert!(
        said.contains("a list or a table inside double quotes"),
        "{said}"
    );
}

#[test]
fn a_value_where_the_reader_reads_no_value_leaves_the_configuration_refused_there() {
    // A folded block, an anchor, a tag: the reader refuses each where it
    // begins. A value printed in one goes in whole and is never read, and
    // the configuration is refused at the same place as without it.
    for (template, line) in [
        ("a: 1\nb: >\n  {{ v }}\n", 2),
        ("a: &x {{ v }}\n", 1),
        ("a: !t {{ v }}\n", 1),
    ] {
        let text = rendered_yaml(template, &with("x\ny: z"));
        assert!(text.contains("\"x\\ny: z\""), "{text}");
        let Err(error) = atomos_yaml::read::<serde_json::Value>(&text) else {
            panic!("{text:?} is read");
        };
        assert_eq!(
            error.location().line(),
            line,
            "{text:?}: {}",
            atomos_error::said(&error)
        );
    }
}

#[test]
fn a_marking_character_in_the_template_is_refused_at_its_place() {
    let said = refused("a: 1\nb: \"\u{e000}\"\n", &Context::new());
    assert!(said.starts_with("a.yaml:2"), "{said}");
    assert!(said.contains("U+E000"), "{said}");
}

#[test]
fn a_configuration_that_prints_no_value_is_its_text_as_rendered() {
    // Nothing to place: what the engine wrote is the configuration, loops and
    // conditions done, whatever the text around them is.
    let template = "a: 1\n{% for i in range(2) %}- x\n{% endfor %}{% if false %}b{% endif %}c: [\n";
    assert_eq!(
        rendered_yaml(template, &Context::new()),
        "a: 1\n- x\n- x\nc: [\n"
    );
}

#[test]
fn a_value_may_hold_the_characters_marks_are_made_of() {
    // What makes a mark is the formatter, not a value's text: a value that
    // holds the characters -- here the whole of the next value's mark, beside
    // that value -- is printed as itself.
    let mark = "\u{e000}1\u{e001}";
    let context = Context::new().with("v", mark).with("w", "x");
    let text = rendered_yaml(
        "a: \"{{ v }}{{ w }}\"\nb: [{{ v }}, {{ w }}]\n# {{ v }} {{ w }}\n",
        &context,
    );
    assert_eq!(text.lines().nth(2), Some(format!("# {mark} x").as_str()));
    let read: BTreeMap<String, serde_json::Value> = read(&text);
    assert_eq!(read["a"], format!("{mark}x").as_str());
    assert_eq!(read["b"], serde_json::json!([mark, "x"]));
}

#[test]
fn a_template_that_is_not_one_says_where() {
    let Err(error) = render_yaml("a.yaml", "a: 1\n{% for x in %}\n", &Context::new()) else {
        panic!("that is not a template");
    };
    assert!(matches!(error, Error::Unreadable { .. }));
    assert!(
        error.to_string().starts_with("a.yaml:2:"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_name_nobody_set_is_still_named() {
    let said = refused("a: {{ missing }}\n", &with("x"));
    assert_eq!(
        said,
        "a.yaml:1:7: `missing` is not set; the names that are: v"
    );
}

#[test]
fn a_value_is_nested_as_deep_as_thirty_two_and_no_deeper() {
    // Lists in lists, and tables in tables: at the bound printed, one past
    // it refused -- half as deep as the reader reads, so that the value at
    // the bound is read inside the configuration's own table.
    let nested = |depth: usize, table: bool| {
        (0..depth).fold(Value::from("x"), |inner, _| {
            if table {
                Value::Table(BTreeMap::from([("k".to_owned(), inner)]))
            } else {
                Value::List(vec![inner])
            }
        })
    };
    for table in [false, true] {
        let text = rendered_yaml("a: {{ v }}\n", &Context::new().with("v", nested(32, table)));
        let _: serde_json::Value = read(&text);
        let said = refused("a: {{ v }}\n", &Context::new().with("v", nested(33, table)));
        assert!(said.contains("nested more than 32 deep"), "{said}");
    }
}

#[test]
fn a_table_s_names_are_printed_with_it() {
    // Ten names of a dozen letters: what a table holds is its names as well
    // as its values, and they come back as written.
    let table: BTreeMap<String, Value> = (0..10)
        .map(|index| (format!("a_long_name_{index}"), Value::from(index)))
        .collect();
    let text = rendered_yaml(
        "a: {{ v }}\n",
        &Context::new().with("v", Value::Table(table)),
    );
    let read: BTreeMap<String, BTreeMap<String, i64>> = read(&text);
    assert_eq!(read["a"].len(), 10);
    assert_eq!(read["a"]["a_long_name_9"], 9);
}

#[test]
fn the_bounds_hold_for_a_configuration_too() {
    let Err(error) = render_yaml(
        "a.yaml",
        "{% for i in range(100000) %}{{ v }}\n{% endfor %}",
        &with(&"x".repeat(200)),
    ) else {
        panic!("twenty megabytes of values");
    };
    assert!(matches!(error, Error::Unrenderable { .. }));
    assert!(
        error.to_string().contains("MiB"),
        "{}",
        atomos_error::said(&error)
    );

    // What it renders to, before a value is placed and after -- the first
    // by the engine, which writes no more than the same 16 MiB.
    let said = refused(
        "{% for i in range(100000) %}a: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n{% endfor %}",
        &Context::new(),
    );
    assert!(said.contains("longer than 16 MiB"), "{said}");
    let said = refused("a: {{ v }}\n", &with(&"\u{1}".repeat(3 << 20)));
    assert!(
        said.contains("passed 16 MiB"),
        "escaped, it is six times as long: {said}"
    );

    let deep = (0..70).fold(Value::from("x"), |inner, _| Value::List(vec![inner]));
    let said = refused("a: {{ v }}\n", &Context::new().with("v", deep));
    assert!(said.contains("nested more than 32 deep"), "{said}");
}

#[test]
fn many_small_values_are_held_to_the_bound_as_one_large_one() {
    // The engine writes each value once, its text; the configuration's text
    // holds a mark for it instead, and what is kept to place it. Text of
    // sixteen million bytes and a mark of seven bytes or more for each of a
    // hundred thousand digits are past the bound on the text with its marks,
    // where the engine wrote less.
    let line = "x".repeat(999);
    let said = refused(
        &format!(
            "# {{% for i in range(16000) %}}{line}\n{{% endfor %}}a: \
             {{% for i in range(99000) %}}{{{{ 1 }}}}{{% endfor %}}\n"
        ),
        &Context::new(),
    );
    assert!(said.contains("what it renders to passed 16 MiB"), "{said}");
    // A hundred and sixty-seven letters a hundred thousand times are less
    // than 16 MiB to the engine, and with what is kept to place each, past
    // it.
    let said = refused(
        "a: {% for i in range(99999) %}{{ v }}{% endfor %}\n",
        &with(&"a".repeat(167)),
    );
    assert!(
        said.contains("the values it prints passed 16 MiB"),
        "{said}"
    );
}

#[test]
fn a_configuration_prints_at_most_a_hundred_thousand_values() {
    // Q-129: the count is what a printed value costs -- each is walked, and
    // read again as an event of its own when the result is held to what was
    // meant -- so the count is bounded, a list's items and the list itself
    // among it. A list of a hundred thousand numbers is a hundred thousand
    // and one values.
    let said = refused("a: {{ range(100000)|list }}\n", &Context::new());
    assert!(
        said.contains("it prints more than 100000 values, which no configuration comes near"),
        "{said}"
    );
    let at_the_bound = render_yaml("a.yaml", "a: {{ range(99999)|list }}\n", &Context::new())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let read: std::collections::BTreeMap<String, Vec<u32>> = read(&at_the_bound);
    assert_eq!(read["a"].len(), 99_999);
    // Every print of the configuration together, not each alone.
    let said = refused(
        "a: [{% for i in range(2) %}{% for j in range(50001) %}{{ j }}, {% endfor %}{% endfor %}]\n",
        &Context::new(),
    );
    assert!(said.contains("more than 100000 values"), "{said}");
}

#[test]
fn many_values_in_one_place_are_each_placed_by_their_own() {
    // A thousand values in each kind of place -- where a value goes, inside
    // either quotes, in a block scalar, in a comment -- every one in its own
    // place and its text whole, between values that are numbers.
    let value = "a 'b' \"c\" \\ d: #e";
    let text = rendered_yaml(
        concat!(
            "# {% for i in range(1000) %}{{ i }} {% endfor %}\n",
            "flow: [{% for i in range(1000) %}{{ v }}, {% endfor %}]\n",
            "double: \"{% for i in range(1000) %}<{{ i }}|{{ v }}>{% endfor %}\"\n",
            "single: '{% for i in range(1000) %}<{{ i }}|{{ v }}>{% endfor %}'\n",
            "block: |\n{% for i in range(1000) %}  {{ i }} {{ v }}\n{% endfor %}",
        ),
        &with(value),
    );
    // What the loops write, a thousand times.
    let thousand =
        |each: &dyn Fn(usize) -> String| (0..1000).map(each).collect::<Vec<_>>().concat();
    let numbers = thousand(&|i| format!("{i} "));
    assert_eq!(text.lines().next(), Some(format!("# {numbers}").as_str()));
    let quoted = thousand(&|i| format!("<{i}|{value}>"));
    let read: serde_json::Value = read(&text);
    assert_eq!(read["flow"], serde_json::json!(vec![value; 1000]));
    assert_eq!(read["double"], quoted.as_str());
    assert_eq!(read["single"], quoted.as_str());
    let lines = thousand(&|i| format!("{i} {value}\n"));
    assert_eq!(read["block"], lines.as_str());
}

// --- whatever a value holds ------------------------------------------------------

/// Text that is mostly what YAML treats specially, sometimes anything at all.
fn any_text() -> impl Strategy<Value = String> {
    prop_oneof![
        3 => "[ -~\n\r\t#:'\"\\\\{}\\[\\],&*!|>%@`-]{0,24}",
        1 => any::<String>(),
    ]
}

proptest! {
    #![proptest_config(atomos_testkit::property::cases(
        512,
        "more than the tier's count: a value is written and read in memory, and the text \
         YAML treats specially is drawn in many more forms than cases"
    ))]

    #[test]
    fn where_a_value_goes_it_reads_back_as_itself(value in any_text()) {
        let context = with(&value);
        for template in ["key: {{ v }}\n", "key:   {{ v }} # a comment\n", "- {{ v }}\n", "{{ v }}: x\n"] {
            let text = rendered_yaml(template, &context);
            if template.starts_with('-') {
                let read: Vec<String> = read(&text);
                prop_assert_eq!(&read, &vec![value.clone()], "{:?}", text);
            } else if template.starts_with('{') {
                let read: BTreeMap<String, String> = read(&text);
                prop_assert_eq!(read.keys().collect::<Vec<_>>(), vec![&value], "{:?}", text);
            } else {
                let read: BTreeMap<String, String> = read(&text);
                prop_assert_eq!(&read["key"], &value, "{:?}", text);
            }
        }
    }

    #[test]
    fn in_a_flow_collection_it_is_one_entry(value in any_text()) {
        let text = rendered_yaml("key: [first, {{ v }}, {k: {{ v }}}]\n", &with(&value));
        let read: BTreeMap<String, (String, String, BTreeMap<String, String>)> = read(&text);
        prop_assert_eq!(&read["key"].1, &value, "{:?}", text);
        prop_assert_eq!(&read["key"].2["k"], &value, "{:?}", text);
    }

    #[test]
    fn inside_double_quotes_it_is_part_of_the_text(value in any_text()) {
        let text = rendered_yaml("key: \"<{{ v }}>\"\n", &with(&value));
        let read: BTreeMap<String, String> = read(&text);
        prop_assert_eq!(&read["key"], &format!("<{value}>"), "{:?}", text);
    }

    #[test]
    fn inside_single_quotes_it_is_part_of_the_text_or_refused(value in any_text()) {
        match render_yaml("a.yaml", "key: '<{{ v }}>'\n", &with(&value)) {
            Ok(text) => {
                let read: BTreeMap<String, String> = read(&text);
                prop_assert_eq!(&read["key"], &format!("<{value}>"), "{:?}", text);
            }
            Err(error) => {
                let said = error.to_string();
                prop_assert!(said.contains("inside single quotes") || said.contains("YAML would"), "{}", said);
            }
        }
    }

    #[test]
    fn in_a_block_scalar_it_stays_in_the_block_or_is_refused(value in any_text()) {
        match render_yaml("a.yaml", "key: |\n  first\n  {{ v }}\nnext: x\n", &with(&value)) {
            Ok(text) => {
                let read: BTreeMap<String, String> = read(&text);
                prop_assert_eq!(read.len(), 2, "{:?}", text);
                let expected = format!("first\n{value}").trim_end_matches('\n').to_owned() + "\n";
                prop_assert_eq!(&read["key"], &expected, "{:?}", text);
                prop_assert_eq!(&read["next"], "x");
            }
            Err(error) => {
                let said = error.to_string();
                prop_assert!(said.contains("inside a block scalar") || said.contains("YAML would"), "{}", said);
            }
        }
    }

    #[test]
    fn in_a_comment_it_changes_nothing(value in any_text()) {
        let text = rendered_yaml("key: x # {{ v }}\nnext: y\n", &with(&value));
        let read: BTreeMap<String, String> = read(&text);
        prop_assert_eq!(read.len(), 2, "{:?}", text);
        prop_assert_eq!(&read["key"], "x");
    }
}

// --- whatever the template around it -------------------------------------------

/// Pieces of YAML, mostly what YAML treats specially, put together at random:
/// the place a value lands is then anything at all, not only the places the
/// tests above name.
const PIECES: &[&str] = &[
    "\n", "\n", "\n", "\n", " ", " ", " ", "  ", "    ", "\t", "key", "a", "b", "x y", "k2", "- ",
    "- ", "? ", ": ", ": ", ":", ",", ", ", "\"", "\"", "'", "'", "#", " #", "|", ">", "|2", "|-",
    ">+", "|1", "[", "]", "{", "}", "&a ", "*a", "!t ", "\\", "\\x", "---", "...", "%", "{{ v }}",
    "{{ v }}", "{{ v }}", "{{ v }}", "key: ", "  - ",
];

/// Values that are YAML of their own, or would end what they are printed in.
const AGAINST: &[&str] = &[
    "x, y: z",
    "\", b: \"c",
    "', b: 'c",
    "[a, b]",
    "{p: q}",
    "\" # z",
    "x # y",
    "a\nb: c",
    "a\n- b",
    "a\n  b: c",
    "}",
    "]",
    "*a",
    "!!int 5",
    "5",
    "true",
    "null",
    "  lead",
    "trail  ",
    "\\",
    "\\x41",
    "a\rb: c",
    "\u{2028}",
    "a\n\nb",
    "\n",
    "x: y",
    "- z",
    "a\n---\nb: c",
    "a\n...\n",
    "''",
    "\"\"",
    "#",
    "a\n#c\nd: e",
    "\t",
    "a\n\tb",
];

/// What stands in for the value, to see what the template means.
const STAND_IN: &str = "Zq9";

/// A template of pieces, with a value in it.
fn any_template() -> impl Strategy<Value = String> {
    proptest::collection::vec(proptest::sample::select(PIECES), 2..18)
        .prop_map(|pieces| pieces.concat() + "\n")
        .prop_filter("a value in it", |template| template.contains("{{ v }}"))
}

/// What YAML read, with the stand-in replaced by the value.
fn standing_for(read: &serde_json::Value, value: &str) -> serde_json::Value {
    use serde_json::Value as Read;
    match read {
        Read::String(text) => Read::String(text.replace(STAND_IN, value)),
        Read::Array(items) => {
            Read::Array(items.iter().map(|item| standing_for(item, value)).collect())
        }
        Read::Object(entries) => Read::Object(
            entries
                .iter()
                .map(|(key, item)| (key.replace(STAND_IN, value), standing_for(item, value)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// What YAML read, without the line breaks a block scalar's chomping decides
/// at its end -- a value at the end of a block ends with the block's.
fn unchomped(read: &serde_json::Value) -> serde_json::Value {
    use serde_json::Value as Read;
    match read {
        Read::String(text) => Read::String(text.trim_end_matches('\n').to_owned()),
        Read::Array(items) => Read::Array(items.iter().map(unchomped).collect()),
        Read::Object(entries) => Read::Object(
            entries
                .iter()
                .map(|(key, item)| (key.trim_end_matches('\n').to_owned(), unchomped(item)))
                .collect(),
        ),
        other => other.clone(),
    }
}

proptest! {
    #![proptest_config(atomos_testkit::property::cases(
        2048,
        "more than the tier's count, and than a value's round trip: each case draws a \
         template as well as a value, and most templates refuse or ignore the value"
    ))]

    #[test]
    fn whatever_the_template_around_it_a_value_is_only_itself(
        template in any_template(),
        value in prop_oneof![3 => proptest::sample::select(AGAINST).prop_map(str::to_owned), 1 => any_text()],
    ) {
        // What the template means is what it reads as with a plain word for
        // the value; with the value, it reads as that and nothing else -- or
        // is refused, by the renderer or by YAML.
        prop_assume!(!value.contains(STAND_IN));
        let read = |text: &str| atomos_yaml::read::<serde_json::Value>(text).ok();
        let Some(meant) = render_yaml("a.yaml", &template, &with(STAND_IN)).ok().and_then(|text| read(&text)) else {
            return Ok(());
        };
        let Ok(text) = render_yaml("a.yaml", &template, &with(&value)) else {
            return Ok(());
        };
        let Some(got) = read(&text) else {
            return Ok(());
        };
        let meant = standing_for(&meant, &value);
        if template.contains('|') {
            prop_assert_eq!(unchomped(&got), unchomped(&meant), "{:?} rendered to {:?}", template, text);
        } else {
            prop_assert_eq!(got, meant, "{:?} rendered to {:?}", template, text);
        }
    }
}
