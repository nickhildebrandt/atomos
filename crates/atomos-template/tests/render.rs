// SPDX-License-Identifier: Apache-2.0

//! Rendering, and the three things this engine is configured not to do.
//!
//! The positives are quick — a loop is a loop. What earns the tests is the
//! behaviour a default would have given us: an undefined name rendering as
//! nothing, HTML escaping in a file no browser will ever read, and a template
//! reaching the filesystem through an include.

use atomos_template::{Context, Error, Value, render};
use atomos_testkit::timeout::Timeout;
use proptest::prelude::*;

fn rendered(template: &str, context: &Context) -> String {
    render("a.j2", template, context)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

// --- what an operator can write ---------------------------------------

#[test]
fn a_value_is_put_where_it_is_named() {
    let context = Context::new().with("zone", "Europe/Berlin");
    assert_eq!(rendered("TZ={{ zone }}\n", &context), "TZ=Europe/Berlin\n");

    // A value a module built rather than borrowed, which is what gathering
    // produces.
    let context = Context::new().with("zone", String::from("UTC"));
    assert_eq!(rendered("TZ={{ zone }}\n", &context), "TZ=UTC\n");
}

#[test]
fn a_loop_is_a_loop_and_a_condition_is_a_condition() {
    let context = Context::new()
        .with(
            "resolvers",
            Value::List(vec!["9.9.9.9".into(), "149.112.112.112".into()]),
        )
        .with("strict", true);
    let template = "\
{% for resolver in resolvers %}server={{ resolver }}
{% endfor %}{% if strict %}strict-order
{% endif %}";
    assert_eq!(
        rendered(template, &context),
        "server=9.9.9.9\nserver=149.112.112.112\nstrict-order\n"
    );
}

#[test]
fn the_expressions_and_filters_jinja_has_are_there() {
    // "Real Jinja2 syntax" is the reason this engine was chosen, so the things
    // somebody would reach for are worth one test: arithmetic, comparison,
    // filters, and a default for a value that may not be set.
    let context = Context::new()
        .with("disks", 3)
        .with("pool", "data")
        .with("names", Value::List(vec!["b".into(), "a".into()]));
    let template = "\
{{ pool | upper }} {{ disks * 2 }} {{ 'mirrored' if disks > 1 else 'single' }} \
{{ names | sort | join(',') }} {{ missing | default('none') }}\n";
    assert_eq!(rendered(template, &context), "DATA 6 mirrored a,b none\n");
}

#[test]
fn a_table_is_walked_in_name_order() {
    // §13: two builds of one configuration render one file, so the order a
    // template sees is the order the names sort in and never the order they were
    // set.
    let mut table = std::collections::BTreeMap::new();
    for (name, value) in [("zulu", "1"), ("alpha", "2"), ("mike", "3")] {
        table.insert(name.to_owned(), Value::from(value));
    }
    let context = Context::new().with("settings", Value::Table(table));
    assert_eq!(
        rendered(
            "{% for name, value in settings | items %}{{ name }}={{ value }} {% endfor %}\n",
            &context
        ),
        "alpha=2 mike=3 zulu=1 \n"
    );
}

#[test]
fn the_same_template_and_values_give_the_same_bytes() {
    let context = Context::new()
        .with("one", 1)
        .with("two", Value::List(vec![true.into(), false.into()]));
    let template = "{{ one }} {% for t in two %}{{ t }} {% endfor %}\n";
    assert_eq!(rendered(template, &context), rendered(template, &context));
}

#[test]
fn a_name_set_again_is_replaced() {
    let mut context = Context::new().with("a", 1);
    context.set("b", "two");
    assert_eq!(rendered("{{ a }} {{ b }}", &context), "1 two");
    // Setting a name again replaces it: two values under one name is a
    // template that means one of them and a reader who cannot tell which.
    context.set("a", 2);
    assert_eq!(rendered("{{ a }}", &context), "2");
}

// --- what this engine will not do -------------------------------------

#[test]
fn a_name_nobody_set_is_a_refusal_and_not_an_empty_string() {
    // Jinja's own default renders it as nothing, which in a configuration file
    // is a directive that silently lost its value: `ListenAddress` with nothing
    // after it, a firewall rule with an empty set (§6a).
    let Err(error) = render("sshd.j2", "ListenAddress {{ address }}\n", &Context::new()) else {
        panic!("a name nobody set is not an empty string");
    };
    assert!(matches!(error, Error::Unrenderable { .. }));
    assert_eq!(
        error.to_string(),
        "sshd.j2:1:18: `address` is not set, and no name is"
    );
}

#[test]
fn nothing_is_escaped_for_a_browser_nobody_has() {
    // Every file this project renders is read by something that would choke on
    // `&amp;` -- and a config value with a quote in it is ordinary.
    let context = Context::new().with("options", "a & b \"quoted\" <here>");
    assert_eq!(
        rendered("Options={{ options }}\n", &context),
        "Options=a & b \"quoted\" <here>\n"
    );
}

#[test]
fn a_template_cannot_reach_another_file() {
    // An include needs a loader, a loader is a filesystem, and this crate does
    // not have one: the engine is built without the statements that would ask
    // for another template, so `include` is not one it knows. A template that
    // wants a shared fragment gets it as a value. Asked with files that are
    // there -- this crate's own manifest, where tests run, and one every
    // machine has -- so that a loader, rooted anywhere, would have found one.
    for included in ["Cargo.toml", "/etc/hostname"] {
        let Err(error) = render(
            "a.j2",
            &format!("{{% include '{included}' %}}\n"),
            &Context::new(),
        ) else {
            panic!("a template read {included}");
        };
        let said = error.to_string();
        assert!(said.contains("unknown statement include"), "{said}");
    }
}

#[test]
fn a_template_that_is_not_a_template_says_where() {
    let Err(error) = render("broken.j2", "line one\n{% for x in %}\n", &Context::new()) else {
        panic!("that is not a template");
    };
    assert!(matches!(error, Error::Unreadable { .. }));
    let said = error.to_string();
    assert!(
        said.starts_with("broken.j2:2:"),
        "the line and column: {said}"
    );
    assert!(said.contains("syntax error"), "{said}");
}

#[test]
fn the_newline_a_file_ends_with_is_kept() {
    // A configuration file without a final newline is one some parsers read and
    // others do not, and a template engine that eats it is a surprise nobody
    // needs.
    assert_eq!(rendered("one\ntwo\n", &Context::new()), "one\ntwo\n");
}

#[test]
fn every_kind_of_value_renders_as_the_thing_it_is() {
    let context = Context::new()
        .with("text", "a")
        .with("number", -7)
        .with("truth", false)
        .with("list", Value::List(vec![1.into(), 2.into()]));
    assert_eq!(
        rendered(
            "{{ text }} {{ number }} {{ truth }} {{ list | length }}\n",
            &context
        ),
        // `False`, with a capital: that is what Jinja2 does, and real Jinja2
        // syntax is why this engine was chosen. It is pinned here because it is a
        // trap in a configuration file -- `enabled=False` is not what anything
        // reads -- and the way out is one filter.
        "a -7 False 2\n"
    );
    assert_eq!(
        rendered("enabled={{ truth | lower }}\n", &context),
        "enabled=false\n",
        "which is how a template writes a boolean a config parser will take"
    );
}

#[test]
fn a_decimal_mixes_with_a_whole_number_in_arithmetic() {
    let context = Context::new().with("size", 4_i64).with("factor", 1.5_f64);
    assert_eq!(
        render("sizes", "{{ size * factor }}", &context).expect("it renders"),
        "6.0"
    );
}

#[test]
fn a_name_nobody_set_is_said_beside_the_names_there_are() {
    // A misspelling, found at a glance. The names and not their values: a
    // value can be anything a command printed. And not the line it is on,
    // which in a configuration can hold a secret written where a reference
    // belongs.
    let context = Context::new()
        .with("who", "ada")
        .with("secret_looking", "hunter2");
    let error = render(
        "gw.yaml",
        "name: gw\npassword: hunter2 {{ whom }}\n",
        &context,
    )
    .expect_err("a name nobody set");
    assert_eq!(
        error.to_string(),
        "gw.yaml:2:22: `whom` is not set; the names that are: secret_looking, who"
    );

    // Past twenty, how many more rather than all of them.
    let mut many = Context::new();
    for index in 0..25 {
        many.set(format!("n{index:02}"), index);
    }
    let said = render("many.j2", "{{ missing }}", &many)
        .expect_err("not among them")
        .to_string();
    assert!(said.contains("n19, and 5 more"), "{said}");
    assert!(!said.contains("n20"), "{said}");
    // And twenty are all of them, with none more to count.
    let mut twenty = Context::new();
    for index in 0..20 {
        twenty.set(format!("n{index:02}"), index);
    }
    let said = render("many.j2", "{{ missing }}", &twenty)
        .expect_err("not among them")
        .to_string();
    assert!(said.ends_with("n18, n19"), "{said}");

    // Where the engine marks no name, the line, and still the names.
    let said = render("split.j2", "{{ 'a' ~\n   nope }}", &context)
        .expect_err("nope is not set")
        .to_string();
    assert!(
        said.starts_with("split.j2:2: a name here is not set; the names that are"),
        "{said}"
    );
}

#[test]
fn any_other_failure_says_where_and_quotes_nothing_of_the_file() {
    let said = render("join.j2", "{{ [1, 2] | join(1, 2, 3) }}", &Context::new())
        .expect_err("too many")
        .to_string();
    assert_eq!(said, "join.j2:1:13: too many arguments");

    // What the engine marks can be any expression, and an expression can hold
    // a literal: the text of the file, which no error quotes.
    let said = render(
        "gw.yaml",
        "password: {{ 'hunter2' + 1 }}\n",
        &Context::new(),
    )
    .expect_err("text and a number")
    .to_string();
    assert!(
        said.starts_with("gw.yaml:1:14: invalid operation"),
        "{said}"
    );
    assert!(!said.contains("hunter2"), "{said}");

    // Nor as a name nobody set: a key looked up in a table is an expression.
    let said = render(
        "gw.yaml",
        "{{ who['hunter2'] }}",
        &Context::new().with("who", Value::Table(std::collections::BTreeMap::new())),
    )
    .expect_err("no such key")
    .to_string();
    assert!(!said.contains("hunter2"), "{said}");
    assert!(said.contains("a name here is not set"), "{said}");
}

#[test]
fn a_mistake_whose_place_the_engine_cannot_draw_is_still_said() {
    // Found by fuzzing: a loop with no name before `in` leaves the engine an
    // error whose span ends before it starts, and drawing it subtracted the
    // start from the end -- a crash in the middle of saying what went wrong.
    let context = Context::new().with("admins", Value::List(vec![Value::Text("ada".to_owned())]));
    let Err(error) = render(
        "users.j2",
        "users:\n{%- for       in admins %}\n  - name: {{ admin.name }}\n{%- endfor %}\n",
        &context,
    ) else {
        panic!("that is not a loop");
    };
    assert!(
        error.to_string().starts_with("users.j2:2: "),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_template_that_works_without_end_is_stopped() {
    // A hundred million turns of a loop are a line to write and an afternoon
    // to wait: the engine is given a bound on its work, and says so.
    let Err(error) = render(
        "loop.j2",
        "{% for a in range(10000) %}{% for b in range(10000) %}{% endfor %}{% endfor %}",
        &Context::new(),
    ) else {
        panic!("a hundred million turns");
    };
    assert!(
        error.to_string().contains("fuel"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn what_a_template_renders_to_is_bounded() {
    // One instruction, twenty megabytes: the bound on the work does not see it,
    // the bound on what comes out does.
    let Err(error) = render("big.j2", "{{ 'x' * 20000000 }}", &Context::new()) else {
        panic!("twenty megabytes");
    };
    assert!(
        error.to_string().contains("16\u{a0}MiB"),
        "{}",
        atomos_error::said(&error)
    );
}

/// What rendering said, or a failure if it had not said it in half a minute:
/// the faults below were waits without end, and a test of one that came back
/// would wait without end too.
fn within_half_a_minute(template: &'static str) -> Result<String, String> {
    let (said, heard) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = said.send(
            render("repeat.j2", template, &Context::new())
                .map_err(|error| atomos_error::said(&error)),
        );
    });
    atomos_testkit::waited::received(&heard, Timeout::Answer)
        .unwrap_or_else(|_| panic!("{template} is still rendering after half a minute"))
}

#[test]
fn a_sequence_repeated_past_what_a_length_can_hold_is_refused() {
    // Found by fuzzing (Q-104): the engine multiplied the length unchecked, a
    // panic where overflow is checked -- the release build, now -- and a wrong
    // length where it is not. Now a list the engine makes holds at most a
    // hundred thousand items, and anything longer is refused as it is made.
    for template in [
        "{{ (1, 2) * 18446744073709551615 }}",
        "{{ (1, 2) * 1000000000 }}",
        "{{ [1] * 100001 }}",
    ] {
        let why = within_half_a_minute(template).expect_err("too long");
        assert!(why.contains("more than 100000 items"), "{template}: {why}");
    }
}

#[test]
fn an_empty_sequence_repeated_is_empty_at_once() {
    // An empty sequence repeated 3 * 10^18 times was that many turns of
    // nothing, inside one instruction neither bound sees.
    assert_eq!(
        within_half_a_minute("{{ 0 * (1,) * 3000000000000000000 }}"),
        Ok("[]".to_owned())
    );
}

#[test]
fn a_long_sequence_stops_where_the_output_does() {
    // Printing went on walking the sequence after the bound on the output had
    // refused the rest of it: a billion entries after the first sixteen
    // mebibytes. A list may no longer be that long, but one that holds
    // another many times over prints as long, and stops at the same bound.
    for template in [
        "{{ [[1, 2] * 50000] * 100000 }}",
        "{% set a = [[1, 2] * 50000] * 100000 %}{{ a ~ '' }}",
        "{% set a = [[1, 2] * 50000] * 100000 %}{{ a|string|length }}",
        "{% set a = [[1, 2] * 50000] * 100000 %}{{ a|join }}",
    ] {
        let why = within_half_a_minute(template).expect_err("past the bound");
        assert!(why.contains("16\u{a0}MiB"), "{template}: {why}");
    }
}

// --- what any text and any value come to --------------------------------

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn text_with_no_opening_brace_renders_as_itself(
        text in "[a-zA-Z0-9 .,:;=#%}\\n\\t/_-]{0,200}",
    ) {
        // Requirement: a file template is the file with its values put in,
        // nothing else changed (decision 0030: no escaping, the line break a
        // file ends with kept). Technique: property over text holding every
        // character Jinja gives a meaning after a `{`. Oracle: the text.
        prop_assert_eq!(rendered(&text, &Context::new()), text);
    }

    #[test]
    fn a_value_is_put_in_as_it_is_whatever_it_holds(
        value in prop::collection::vec(any::<char>(), 0..64)
            .prop_map(|characters| characters.into_iter().collect::<String>()),
    ) {
        // Requirement: decision 0030, nothing escaped -- a value is the
        // file's text where it is named. Technique: property over any
        // characters, those of HTML's escapes and Jinja's syntax among
        // them. Oracle: the text around it and the value as given.
        let context = Context::new().with("v", value.clone());
        prop_assert_eq!(rendered("a={{ v }}\n", &context), format!("a={value}\n"));
    }
}
