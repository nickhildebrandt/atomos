// SPDX-License-Identifier: Apache-2.0

//! The engine as Rust code uses it: the environment and its settings, a
//! template rendered with a context, the errors it says, values made from
//! Rust, objects the engine asks, and the writer a render writes into.
//! What a template does is `jinja2.rs`'s to say; this is the rest.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error as _;
use std::fmt::{self, Write as _};
use std::io;
use std::sync::Arc;

use atomos_jinja::{
    Enumerator, Environment, Error, ErrorKind, Object, ObjectRepr, State, Value, ValueKind,
};

fn render_with(
    environment: &Environment<'_>,
    template: &str,
    context: Value,
) -> Result<String, Error> {
    let template = environment.template_from_named_str("api", template)?;
    let mut out = Vec::new();
    template.render_to_write(context, &mut out)?;
    Ok(String::from_utf8(out).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))))
}

fn render(template: &str, context: Value) -> Result<String, Error> {
    render_with(&Environment::new(), template, context)
}

fn rendered(template: &str, context: Value) -> String {
    render(template, context)
        .unwrap_or_else(|error| panic!("{template}: {}", atomos_error::said(&error)))
}

fn refused(template: &str, context: Value) -> Error {
    match render(template, context) {
        Ok(text) => panic!("{template} rendered to {text:?}"),
        Err(error) => error,
    }
}

fn context(pairs: &[(&str, Value)]) -> Value {
    pairs
        .iter()
        .map(|(name, value)| (Value::from(*name), value.clone()))
        .collect()
}

// --- the environment ---------------------------------------------------------

#[test]
fn a_default_environment_is_a_new_one() {
    let made = Environment::default();
    assert_eq!(
        render_with(&made, "{{ 1 + 1 }}", Value::from(())).ok(),
        Some("2".to_owned())
    );
    let shown = format!("{made:?}");
    assert!(shown.starts_with("Environment"), "{shown}");
    assert!(shown.contains("range"), "the globals: {shown}");
    assert!(shown.contains("upper"), "the filters: {shown}");
}

#[test]
fn an_environment_of_html_escapes_every_template_without_a_block() {
    let context = context(&[("a", Value::from("<b & 'c'>"))]);
    // As Jinja2 has it by default: nothing escaped outside a block.
    assert_eq!(
        rendered("{{ a }}", context.clone()),
        "<b & 'c'>",
        "the default"
    );
    let mut environment = Environment::new();
    environment.set_html_escaped();
    for (template, written) in [
        ("{{ a }}", "&lt;b &amp; &#39;c&#39;&gt;"),
        ("{{ a|safe }}", "<b & 'c'>"),
        (
            "{% set b %}{{ a }}{% endset %}{{ b }}",
            "&lt;b &amp; &#39;c&#39;&gt;",
        ),
        (
            "{% autoescape false %}{{ a }}{% endautoescape %}",
            "<b & 'c'>",
        ),
        (
            "{% autoescape false %}{% endautoescape %}{{ a }}",
            "&lt;b &amp; &#39;c&#39;&gt;",
        ),
        (
            "{{ a|tojson }}",
            "\"\\u003cb \\u0026 \\u0027c\\u0027\\u003e\"",
        ),
    ] {
        assert_eq!(
            render_with(&environment, template, context.clone())
                .ok()
                .as_deref(),
            Some(written),
            "{template}"
        );
    }
}

#[test]
fn the_final_line_break_is_kept() {
    assert_eq!(rendered("a\n", Value::from(())), "a\n");
    // As every line break in the template's text, Jinja2's way.
    assert_eq!(rendered("a\r\nb\r\n", Value::from(())), "a\nb\n");
}

#[test]
fn a_filter_added_is_one_a_template_can_use() {
    let mut environment = Environment::new();
    environment.add_filter("twice", |value: Value| {
        Value::from(format!("{value}{value}"))
    });
    let said = render_with(
        &environment,
        "{{ 'ab'|twice }}{{ 1|twice }}",
        Value::from(()),
    );
    assert_eq!(said.ok().as_deref(), Some("abab11"));
}

#[test]
fn the_fuel_bounds_a_render_and_says_so() {
    let mut environment = Environment::new();
    environment.set_fuel(100);
    let error = render_with(
        &environment,
        "{% for i in range(1000) %}{{ i }}{% endfor %}",
        Value::from(()),
    )
    .expect_err("out of fuel");
    assert_eq!(error.kind(), ErrorKind::OutOfFuel);
    // Enough fuel renders the same template.
    environment.set_fuel(100_000);
    assert!(
        render_with(
            &environment,
            "{% for i in range(1000) %}{{ i }}{% endfor %}",
            Value::from(())
        )
        .is_ok()
    );
}

#[test]
fn text_written_is_paid_for_in_fuel() {
    // A few instructions, and megabytes written: the text is what costs.
    let mut environment = Environment::new();
    environment.set_fuel(10_000);
    let error = render_with(&environment, "{{ 'x' * 1000000 }}", Value::from(()))
        .expect_err("a megabyte is more than ten thousand fuel");
    assert_eq!(error.kind(), ErrorKind::OutOfFuel);
}

/// Each of these is a handful of instructions that did millions of steps
/// inside its values -- all of which rendered within a million fuel before
/// that work was paid for, some for hours at a build's fuel.
fn runs_out(rows: &[(&str, String)]) {
    for (what, template) in rows {
        let mut environment = Environment::new();
        environment.set_fuel(1_000_000);
        let error = render_with(&environment, template, Value::from(()))
            .expect_err(&format!("{what}: rendered within the fuel"));
        assert_eq!(
            error.kind(),
            ErrorKind::OutOfFuel,
            "{what}: {}",
            atomos_error::said(&error)
        );
    }
}

/// A thousand turns of a loop.
const TURNS: &str = "{% for i in range(1000) %}";

#[test]
fn the_items_one_instruction_goes_through_are_paid_for() {
    let turns = TURNS;
    let doubled = "{% set ns = namespace(a=[1], b=[1]) %}{% for i in range(40) %}\
                   {% set ns.a = [ns.a, ns.a] %}{% set ns.b = [ns.b, ns.b] %}{% endfor %}";
    runs_out(&[
        (
            "the items a filter goes through",
            format!("{{% set l = range(100000)|list %}}{turns}{{{{ l|sum }}}}{{% endfor %}}"),
        ),
        (
            "the tuples a zip makes, each as wide as its arguments are many",
            "{{ (range(3000)|zip(*[range(3000)]*2999))|list|length }}".to_owned(),
        ),
        (
            "lists that share their items, compared as often as they share them",
            format!("{doubled}{{{{ ns.a == ns.b }}}}"),
        ),
        (
            "lists that share their items, ordered",
            format!("{doubled}{{{{ ns.a < ns.b }}}}"),
        ),
        (
            "a zip asked whether it is empty, which starts on each of its values",
            format!(
                "{{% set z = [1]|zip(*[[1]]*99999) %}}{turns}{{% if z %}}{{% endif %}}{{% endfor %}}"
            ),
        ),
        (
            "a chain of empty tables asked whether it is empty",
            format!(
                "{{% set c = {{}}|chain(*[{{}}]*99999) %}}{turns}{{{{ c|length }}}}{{% endfor %}}"
            ),
        ),
        (
            "a chain of empty lists gone through",
            format!(
                "{{% set c = []|chain(*[[]]*99999) %}}{turns}{{% for x in c %}}{{% endfor %}}{{% endfor %}}"
            ),
        ),
        (
            "a chain of empty texts gone through",
            format!(
                "{{% set c = ''|chain(*['']*99999) %}}{turns}{{% for x in c %}}{{% endfor %}}{{% endfor %}}"
            ),
        ),
        (
            "a table's keys copied out to give the first of them",
            format!(
                "{{% set t = dict(range(10000)|zip(range(10000))) %}}{turns}{{{{ t|first }}}}{{% endfor %}}"
            ),
        ),
        (
            "a chain of tables looked through for a key",
            format!(
                "{{% set c = {{'x': 1}}|chain(*[{{'y': 2}}]*9999) %}}{turns}{{{{ c.x }}}}{{% endfor %}}"
            ),
        ),
        (
            "a namespace of ten thousand values, walked for its depth in a list made of it",
            format!(
                "{{% set ns = namespace(dict(range(10000)|map('string')|zip(range(10000)))) %}}\
                 {turns}{{% set y = [ns] %}}{{% endfor %}}"
            ),
        ),
        (
            "a list made of one that holds ten thousand lists, walked for its depth",
            format!("{{% set l = [[[1]]*10000]*10 %}}{turns}{{% set y = [l] %}}{{% endfor %}}"),
        ),
    ]);
}

#[test]
fn the_text_one_instruction_reads_is_paid_for() {
    let turns = TURNS;
    let text = "{% set a = 'x' * 100000 %}{% set b = 'x' * 100000 %}";
    runs_out(&[
        (
            "text compared",
            format!("{text}{turns}{{% if a == b %}}{{% endif %}}{{% endfor %}}"),
        ),
        (
            "text counted",
            format!("{text}{turns}{{{{ a|length }}}}{{% endfor %}}"),
        ),
        (
            "text searched",
            format!("{text}{turns}{{{{ 'y' in a }}}}{{% endfor %}}"),
        ),
        (
            "text handed to a test",
            format!("{text}{turns}{{{{ a is lower }}}}{{% endfor %}}"),
        ),
        (
            "text gone through by a filter",
            format!("{text}{turns}{{{{ a|min }}}}{{% endfor %}}"),
        ),
        (
            "text lowered to sort it",
            format!("{text}{{{{ ([a] * 1000)|sort|length }}}}"),
        ),
        (
            "text lowered to find what repeats",
            format!("{text}{{{{ ([a] * 1000)|unique|list|length }}}}"),
        ),
        (
            "text sliced",
            format!("{text}{turns}{{{{ a[1:] is string }}}}{{% endfor %}}"),
        ),
        (
            "text sliced by a step that keeps little of it",
            format!("{text}{turns}{{{{ a[::100000] }}}}{{% endfor %}}"),
        ),
        (
            "an attribute's path, read for each item it is looked up on",
            "{% set p = 'x' * 100000 %}{{ ([{}] * 1000)|map(attribute=p)|list|length }}".to_owned(),
        ),
    ]);
}

#[test]
fn a_render_that_runs_out_inside_a_value_says_so_and_nothing_else() {
    // Work that runs out inside a value stops short and answers wrongly --
    // too few items, two lists equal that are not. Whatever fuel the render
    // has, it renders as it should or it runs out: what was answered wrongly
    // never reaches the output, nor any other error.
    for template in [
        "{% set (a, b) = range(2)|zip(range(2))|list %}{{ a }}{{ b }}",
        "{{ [[1, 2], [3, 4]] == [[1, 2], [3, 4]] }}{{ [[1, 2], [3]] < [[1, 2], [3, 4]] }}",
        "{{ ({'a': [1, 2]}|chain({'b': 3})).a }}{{ [3, 1, 2]|sort|join }}{{ 'cab'|list|unique|list }}",
        "{{ ('x' * 200) == ('x' * 200) }}{{ 'x' in 'y' * 300 }}{{ ('ab' * 100)|length }}",
        "{% for x in [1, 2]|zip('ab')|reverse %}{{ x|join }}{% endfor %}",
    ] {
        let answer = rendered(template, Value::from(()));
        let mut fuel = 1;
        loop {
            let mut environment = Environment::new();
            environment.set_fuel(fuel);
            match render_with(&environment, template, Value::from(())) {
                Ok(text) => {
                    assert_eq!(text, answer, "{template} at {fuel} fuel");
                    break;
                }
                Err(error) => assert_eq!(
                    error.kind(),
                    ErrorKind::OutOfFuel,
                    "{template} at {fuel} fuel: {}",
                    atomos_error::said(&error)
                ),
            }
            fuel += 1;
        }
    }
}

#[test]
fn a_render_inside_a_render_spends_its_own_fuel() {
    // A filter that renders a template of its own with the fuel it is given:
    // the inner render has that fuel and runs out of it, and the outer one
    // goes on with what it had -- a hundred fuel, far less than the inner
    // renders spend, so that an outer render left with what an inner one
    // left, or charged for it, runs out at its next instruction.
    let mut environment = Environment::new();
    environment.set_fuel(100);
    environment.add_filter("inner", |fuel: Value| {
        let mut inner = Environment::new();
        inner.set_fuel(fuel.to_string().parse().unwrap_or(0));
        Value::from(
            render_with(
                &inner,
                "{% for i in range(100) %}{% endfor %}done",
                Value::from(()),
            )
            .unwrap_or_else(|error| format!("{:?}", error.kind())),
        )
    });
    assert_eq!(
        render_with(
            &environment,
            "{{ 1000|inner }} {{ 10|inner }}.",
            Value::from(())
        )
        .ok()
        .as_deref(),
        Some("done OutOfFuel.")
    );
}

#[test]
fn a_source_past_sixteen_mebibytes_is_refused() {
    let source = "x".repeat((16 << 20) + 1);
    let environment = Environment::new();
    let error = environment
        .template_from_named_str("big", &source)
        .expect_err("too long");
    assert_eq!(error.kind(), ErrorKind::InvalidOperation);
    assert!(
        error.to_string().contains("16\u{a0}MiB"),
        "{}",
        atomos_error::said(&error)
    );
    let fits = "x".repeat(16 << 20);
    assert!(environment.template_from_named_str("fits", &fits).is_ok());
}

#[test]
fn a_power_past_what_an_integer_holds_is_refused() {
    // Past a 32-bit exponent only nought, one and minus one have a power an
    // integer holds; Python would work out four gigabits of digits.
    for (template, said) in [
        ("{{ 0 ** 4294967296 }}", "0"),
        ("{{ 1 ** 4294967296 }}", "1"),
        ("{{ (-1) ** 4294967296 }}", "1"),
        ("{{ (-1) ** 4294967297 }}", "-1"),
    ] {
        assert_eq!(rendered(template, Value::from(())), said, "{template}");
    }
    let error = refused("{{ 2 ** 4294967296 }}", Value::from(()));
    assert_eq!(error.kind(), ErrorKind::InvalidOperation);
    assert!(
        error.to_string().contains("**"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn text_a_filter_makes_past_sixteen_mebibytes_is_refused() {
    // Each just past the bound once it is made, from text within it: three
    // bytes a quoted space, four a `<` escaped, the text as it is with
    // nothing to take out, and an indentation of that many spaces.
    let past = (16 << 20) + 1;
    for (template, text) in [
        ("{{ text|urlencode }}", " ".repeat(past / 3 + 1)),
        ("{{ text|forceescape }}", "<".repeat(past / 4 + 1)),
        ("{{ text|striptags }}", "x".repeat(past)),
        ("{{ 1|tojson(indent=16777217) }}", String::new()),
    ] {
        let error = refused(template, context(&[("text", Value::from(text))]));
        assert_eq!(error.kind(), ErrorKind::InvalidOperation, "{template}");
        assert!(
            error.to_string().contains("16\u{a0}MiB"),
            "{template}: {}",
            atomos_error::said(&error)
        );
    }
}

#[test]
fn a_template_shows_its_name() {
    let environment = Environment::new();
    let template = environment
        .template_from_named_str("shown.j2", "x")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(format!("{template:?}").contains("shown.j2"));
}

// --- the output ---------------------------------------------------------------

#[test]
fn a_writer_that_fails_is_a_write_failure_with_its_cause() {
    struct Refusing;
    impl io::Write for Refusing {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("disk full"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let environment = Environment::new();
    let template = environment
        .template_from_named_str("w", "text{{ 1 }}")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let error = template
        .render_to_write(Value::from(()), Refusing)
        .expect_err("refused");
    assert_eq!(error.kind(), ErrorKind::WriteFailure);
    let cause = error.source().map(ToString::to_string);
    assert_eq!(cause.as_deref(), Some("disk full"));
}

// --- errors -----------------------------------------------------------------

#[test]
fn every_kind_says_what_it_is() {
    let kinds = [
        (ErrorKind::InvalidOperation, "invalid operation"),
        (ErrorKind::SyntaxError, "syntax error"),
        (ErrorKind::TooManyArguments, "too many arguments"),
        (ErrorKind::MissingArgument, "missing argument"),
        (ErrorKind::UnknownFilter, "unknown filter"),
        (ErrorKind::UnknownTest, "unknown test"),
        (ErrorKind::UnknownFunction, "unknown function"),
        (ErrorKind::UnknownMethod, "unknown method"),
        (ErrorKind::BadEscape, "bad string escape"),
        (ErrorKind::UndefinedError, "undefined value"),
        (ErrorKind::CannotUnpack, "cannot unpack"),
        (ErrorKind::WriteFailure, "failed to write output"),
        (ErrorKind::OutOfFuel, "engine ran out of fuel"),
        (ErrorKind::Defect, "defect of the engine"),
    ];
    for (kind, said) in kinds {
        assert_eq!(kind.to_string(), said);
        let error = Error::from(kind);
        assert_eq!(error.to_string(), said);
        assert_eq!(error.kind(), kind);
        assert_eq!(error.detail(), None);
        assert_eq!(error.line(), None);
        assert_eq!(error.range(), None);
    }
    let kinds: BTreeSet<ErrorKind> = kinds.iter().map(|(kind, _)| *kind).collect();
    assert_eq!(kinds.len(), 14);
}

#[test]
fn an_error_made_by_hand_carries_its_words() {
    let error = Error::new(ErrorKind::InvalidOperation, "the words");
    assert_eq!(error.to_string(), "invalid operation: the words");
    assert_eq!(error.detail(), Some("the words"));
    let shown = format!("{error:?}");
    assert!(
        shown.contains("InvalidOperation") && shown.contains("the words"),
        "{shown}"
    );
}

#[test]
fn a_syntax_error_says_where() {
    let environment = Environment::new();
    let error = environment
        .template_from_named_str("place.j2", "line one\n{{ 1 + }}")
        .expect_err("syntax");
    assert_eq!(error.kind(), ErrorKind::SyntaxError);
    assert_eq!(error.line(), Some(2));
    let range = error.range().unwrap_or_else(|| panic!("no range"));
    assert!(range.start <= range.end && range.end <= 20, "{range:?}");
    assert!(
        error.to_string().ends_with("(in place.j2:2)"),
        "{}",
        atomos_error::said(&error)
    );
    let shown = format!("{error:?}");
    assert!(
        shown.contains("place.j2") && shown.contains("line: 2"),
        "{shown}"
    );
}

#[test]
fn a_syntax_error_far_along_a_line_says_where() {
    // A column past 65535 is held as 65535; the lexer's error there once
    // stepped one past it, which overflowed.
    let environment = Environment::new();
    let source = format!("{}{{{{ ` }}}}", "x".repeat(70_000));
    let error = environment
        .template_from_named_str("long.j2", &source)
        .expect_err("syntax");
    assert_eq!(error.kind(), ErrorKind::SyntaxError);
    assert_eq!(error.line(), Some(1));
    let range = error.range().unwrap_or_else(|| panic!("no range"));
    assert_eq!(source.get(range.clone()), Some("`"), "{range:?}");
    // A character past ASCII -- e with an acute accent -- is marked whole.
    let error = environment
        .template_from_named_str("wide.j2", "{{ \u{e9} }}")
        .expect_err("syntax");
    let range = error.range().unwrap_or_else(|| panic!("no range"));
    assert_eq!(
        "{{ \u{e9} }}".get(range.clone()),
        Some("\u{e9}"),
        "{range:?}"
    );
}

#[test]
fn an_error_while_rendering_says_where() {
    let error = refused("a\nb\n{{ 1 / 0 }}", Value::from(()));
    assert_eq!(error.kind(), ErrorKind::InvalidOperation);
    assert_eq!(error.line(), Some(3));
    let range = error.range().unwrap_or_else(|| panic!("no range"));
    assert_eq!(&"a\nb\n{{ 1 / 0 }}"[range], "1 / 0");
}

#[test]
fn an_error_with_a_cause_says_it() {
    let error = refused("{{ [1, 2]|join(1, 2, 3) }}", Value::from(()));
    assert_eq!(error.kind(), ErrorKind::TooManyArguments);
    let error = refused("{% for x in 5 %}{% endfor %}", Value::from(()));
    let shown = format!("{error:?}");
    assert!(shown.contains("kind"), "{shown}");
}

// --- values -----------------------------------------------------------------

#[test]
fn rust_values_become_the_kinds_a_template_knows() {
    let cases: Vec<(Value, ValueKind, &str)> = vec![
        (Value::from(()), ValueKind::None, "None"),
        (Value::from(true), ValueKind::Bool, "True"),
        (Value::from(false), ValueKind::Bool, "False"),
        (Value::from(7u32), ValueKind::Number, "7"),
        (Value::from(-7i32), ValueKind::Number, "-7"),
        (
            Value::from(u64::MAX),
            ValueKind::Number,
            "18446744073709551615",
        ),
        (
            Value::from(i64::MIN),
            ValueKind::Number,
            "-9223372036854775808",
        ),
        (Value::from(7usize), ValueKind::Number, "7"),
        (
            Value::from(i128::MIN),
            ValueKind::Number,
            "-170141183460469231731687303715884105728",
        ),
        (
            Value::from(u128::MAX),
            ValueKind::Number,
            "340282366920938463463374607431768211455",
        ),
        (Value::from(0.1f64), ValueKind::Number, "0.1"),
        (Value::from(1e16), ValueKind::Number, "1e+16"),
        (Value::from('\u{e9}'), ValueKind::String, "\u{e9}"),
        (Value::from("text"), ValueKind::String, "text"),
        (
            Value::from(String::from("owned")),
            ValueKind::String,
            "owned",
        ),
        (Value::from(None::<i32>), ValueKind::None, "None"),
        (Value::from(Some(5)), ValueKind::Number, "5"),
        (Value::from(vec![1, 2]), ValueKind::Seq, "[1, 2]"),
        (
            Value::from([Value::from("a"), Value::from(1)]),
            ValueKind::Seq,
            "['a', 1]",
        ),
        (Value::from_iter([1, 2, 3]), ValueKind::Seq, "[1, 2, 3]"),
        (
            Value::from_iter([("b", 2), ("a", 1)]),
            ValueKind::Map,
            "{'a': 1, 'b': 2}",
        ),
        (
            Value::from(BTreeMap::from([(Value::from(1), "one")])),
            ValueKind::Map,
            "{1: 'one'}",
        ),
    ];
    for (value, kind, shown) in cases {
        assert_eq!(value.kind(), kind, "{value:?}");
        assert_eq!(value.to_string(), shown);
        assert!(!value.is_undefined());
    }
}

#[test]
fn a_value_holding_an_error_fails_where_it_is_used() {
    let broken = Value::from(Error::new(ErrorKind::InvalidOperation, "broken on purpose"));
    assert_eq!(broken.kind(), ValueKind::Invalid);
    assert!(broken.to_string().contains("broken on purpose"));
    for template in [
        "{{ v }}",
        "{% if v %}{% endif %}",
        "{{ v|upper }}",
        "{{ [v]|first + 1 }}",
    ] {
        let error = refused(template, context(&[("v", broken.clone())]));
        assert_eq!(error.detail(), Some("broken on purpose"), "{template}");
    }
    // Held more than once, it is copied out of the value each time.
    let list = Value::from(vec![broken.clone(), broken]);
    let error = refused(
        "{% for x in v %}{{ x }}{% endfor %}",
        context(&[("v", list)]),
    );
    assert_eq!(error.detail(), Some("broken on purpose"));
}

#[test]
fn values_are_asked_as_a_template_asks_them() {
    let list = Value::from(vec!["a", "b"]);
    assert!(list.is_true());
    assert!(!Value::from(Vec::<Value>::new()).is_true());
    assert_eq!(list.get_item(&Value::from(1)).ok(), Some(Value::from("b")));
    assert!(
        list.get_item(&Value::from(5))
            .is_ok_and(|item| item.is_undefined())
    );
    let items: Vec<Value> = list.try_iter().map_or_default(Iterator::collect);
    assert_eq!(items, [Value::from("a"), Value::from("b")]);
    assert!(Value::from(5).try_iter().is_err());
    assert_eq!(Value::from("text").as_str(), Some("text"));
    assert_eq!(Value::from(5).as_str(), None);
    let iter = Value::from("ab")
        .try_iter()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(format!("{iter:?}").contains("ValueIter"));
}

#[test]
fn values_order_and_hash_as_equals_should() {
    let mut set = BTreeSet::new();
    for value in [
        Value::from(1),
        Value::from(1.0),
        Value::from(true),
        Value::from("1"),
        Value::from(2),
    ] {
        set.insert(value);
    }
    // One, a float one and a truth are one number, as in Python.
    assert_eq!(set.len(), 3, "{set:?}");
    let hashed: std::collections::HashSet<Value> =
        [Value::from(1), Value::from(1.0), Value::from(2u64)]
            .into_iter()
            .collect();
    assert_eq!(hashed.len(), 2);
    assert!(Value::from(1) < Value::from(2));
    assert!(Value::from("a") < Value::from("b"));
}

// --- objects ------------------------------------------------------------------

/// A thing that is called, and answers a method.
#[derive(Debug)]
struct Greeter;

impl Object for Greeter {
    fn repr(self: &Arc<Self>) -> ObjectRepr {
        ObjectRepr::Plain
    }

    fn get_value(self: &Arc<Self>, key: &Value) -> Option<Value> {
        (key.as_str() == Some("name")).then(|| Value::from("greeter"))
    }

    fn call(self: &Arc<Self>, _: &State<'_, '_>, args: &[Value]) -> Result<Value, Error> {
        Ok(Value::from(format!("hello {}", args.len())))
    }

    fn is_callable(self: &Arc<Self>) -> bool {
        true
    }

    fn call_method(
        self: &Arc<Self>,
        _: &State<'_, '_>,
        method: &str,
        args: &[Value],
    ) -> Result<Value, Error> {
        match method {
            "shout" => Ok(Value::from(format!(
                "{}!",
                args.first().map_or_default(ToString::to_string)
            ))),
            _ => Err(Error::from(ErrorKind::UnknownMethod)),
        }
    }
}

/// A list the engine asks by index.
#[derive(Debug)]
struct Squares(usize);

impl Object for Squares {
    fn repr(self: &Arc<Self>) -> ObjectRepr {
        ObjectRepr::Seq
    }

    fn get_value(self: &Arc<Self>, key: &Value) -> Option<Value> {
        let index = usize::try_from(
            key.as_str()
                .map_or_else(|| key.to_string(), str::to_owned)
                .parse::<u64>()
                .ok()?,
        )
        .ok()?;
        (index < self.0).then(|| Value::from(index * index))
    }

    fn enumerate(self: &Arc<Self>) -> Enumerator {
        Enumerator::Seq(self.0)
    }
}

/// A table that enumerates its keys.
#[derive(Debug)]
struct Table;

impl Object for Table {
    fn get_value(self: &Arc<Self>, key: &Value) -> Option<Value> {
        match key.as_str()? {
            "a" => Some(Value::from(1)),
            "b" => Some(Value::from(2)),
            _ => None,
        }
    }

    fn enumerate(self: &Arc<Self>) -> Enumerator {
        Enumerator::Values(vec![Value::from("a"), Value::from("b")])
    }
}

/// Items one after another, with no length to ask.
#[derive(Debug)]
struct Stream;

impl Object for Stream {
    fn repr(self: &Arc<Self>) -> ObjectRepr {
        ObjectRepr::Iterable
    }

    fn enumerate(self: &Arc<Self>) -> Enumerator {
        Enumerator::Iter(Box::new((1..=3).map(Value::from)))
    }
}

/// An object nested `n` deep, whose one item is made afresh each time it is
/// gone through: an object of `n - 1`, or none at nought.
#[derive(Debug)]
struct Fresh(usize);

impl Object for Fresh {
    fn repr(self: &Arc<Self>) -> ObjectRepr {
        ObjectRepr::Iterable
    }

    fn enumerate(self: &Arc<Self>) -> Enumerator {
        let below = self.0.checked_sub(1);
        Enumerator::Iter(Box::new(
            below
                .map(|below| Value::from_object(Fresh(below)))
                .into_iter(),
        ))
    }
}

/// An object that has nothing.
#[derive(Debug)]
struct Nothing;

impl Object for Nothing {}

/// A function that answers with the render it is called in, as its debug
/// form shows it.
#[derive(Debug)]
struct Showing;

impl Object for Showing {
    fn call(self: &Arc<Self>, state: &State<'_, '_>, _: &[Value]) -> Result<Value, Error> {
        Ok(Value::from(format!("{state:?}")))
    }
}

#[test]
fn a_render_shows_itself_to_an_object_it_calls() {
    let shown = rendered(
        "{% set x = 1 %}{{ show() }}",
        context(&[("show", Value::from_object(Showing))]),
    );
    assert!(
        shown.contains("State") && shown.contains("\"api\"") && shown.contains("auto_escape"),
        "{shown}"
    );
}

#[test]
fn a_plain_object_is_called_and_asked_by_name() {
    let greeter = Value::from_object(Greeter);
    let vars = context(&[("g", greeter.clone())]);
    assert_eq!(
        rendered(
            "{{ g.name }}|{{ g(1, 2) }}|{{ g.shout('hi') }}",
            vars.clone()
        ),
        "greeter|hello 2|hi!"
    );
    assert_eq!(
        refused("{{ g.whisper() }}", vars.clone()).kind(),
        ErrorKind::UnknownMethod
    );
    assert_eq!(
        refused("{{ g|list }}", vars.clone()).kind(),
        ErrorKind::InvalidOperation
    );
    // Printed as its Debug form, and true; callable because it says so,
    // where a table object is not.
    assert_eq!(
        rendered(
            "{{ g }}|{{ g is true }}|{{ 'y' if g }}|{{ g is callable }}",
            vars
        ),
        "Greeter|False|y|True"
    );
    assert_eq!(
        rendered(
            "{{ t is callable }}",
            context(&[("t", Value::from_object(Table))])
        ),
        "False"
    );
    assert!(greeter.downcast_object_ref::<Greeter>().is_some());
    assert!(greeter.downcast_object_ref::<Table>().is_none());
    assert_eq!(greeter.kind(), ValueKind::Plain);
}

#[test]
fn a_list_object_is_gone_through_by_index() {
    let vars = context(&[("s", Value::from_object(Squares(4)))]);
    assert_eq!(
        rendered(
            "{{ s }}|{{ s|length }}|{{ s[2] }}|{{ s|sum }}|{{ s|reverse|list }}|{{ s[1:3] }}",
            vars.clone()
        ),
        "[0, 1, 4, 9]|4|4|14|[9, 4, 1, 0]|[1, 4]"
    );
    assert_eq!(
        rendered("{% for x in s %}{{ loop.revindex }}{% endfor %}", vars),
        "4321"
    );
    let empty = context(&[("s", Value::from_object(Squares(0)))]);
    assert_eq!(
        rendered("{{ s is true }}{{ 'y' if s else 'n' }}{{ s }}", empty),
        "Falsen[]"
    );
}

#[test]
fn a_table_object_is_asked_by_key() {
    let vars = context(&[("t", Value::from_object(Table))]);
    assert_eq!(
        rendered(
            "{{ t }}|{{ t.a }}|{{ t['b'] }}|{{ t|length }}|{{ t|list }}|{{ 'a' in t }}|{{ t.c is defined }}",
            vars.clone()
        ),
        "{'a': 1, 'b': 2}|1|2|2|['a', 'b']|True|False"
    );
    assert_eq!(
        rendered(
            "{% for k, v in t|items %}{{ k }}={{ v }};{% endfor %}",
            vars.clone()
        ),
        "a=1;b=2;"
    );
    assert_eq!(
        rendered("{{ t|dictsort(by='value', reverse=true) }}", vars),
        "[['b', 2], ['a', 1]]"
    );
}

#[test]
fn a_stream_is_gone_through_once_each_time() {
    let vars = context(&[("s", Value::from_object(Stream))]);
    assert_eq!(
        rendered("{{ s|list }}{{ s|list }}", vars.clone()),
        "[1, 2, 3][1, 2, 3]"
    );
    // Its length is known once it is gone through, as a loop needs it.
    assert_eq!(
        rendered(
            "{% for x in s %}{{ loop.length }}{% endfor %}",
            vars.clone()
        ),
        "333"
    );
    assert_eq!(rendered("{{ s|length }}", vars), "3");
}

#[test]
fn an_iterable_is_a_sequence_only_where_it_knows_its_length() {
    /// Items whose number is known only once they are gone through.
    #[derive(Debug)]
    struct Filtered;

    impl Object for Filtered {
        fn repr(self: &Arc<Self>) -> ObjectRepr {
            ObjectRepr::Iterable
        }

        fn enumerate(self: &Arc<Self>) -> Enumerator {
            Enumerator::Iter(Box::new((1..=3).filter(|n| n % 2 == 1).map(Value::from)))
        }
    }

    // `+` joins two lists lazily, as an iterable that knows its length, which
    // Python can take and index; a filtered stream does not know it, and the
    // test does not go through it to find out.
    let vars = context(&[("f", Value::from_object(Filtered))]);
    assert_eq!(
        rendered("{{ ([1, 2] + [3]) is sequence }}|{{ f is sequence }}", vars),
        "True|False"
    );
}

#[test]
fn an_object_that_has_nothing_is_an_empty_table() {
    let nothing = Value::from_object(Nothing);
    assert_eq!(nothing.kind(), ValueKind::Map);
    let vars = context(&[("n", nothing)]);
    assert_eq!(
        rendered(
            "{{ n }}|{{ n|length }}|{{ n.x is defined }}|{{ n is true }}",
            vars.clone()
        ),
        "{}|0|False|False"
    );
    assert_eq!(
        refused("{{ n() }}", vars).kind(),
        ErrorKind::InvalidOperation
    );
}

#[test]
fn objects_show_themselves_for_debugging() {
    // A value shows the object it holds as it prints: a list as one, a
    // plain object as its own `Debug`.
    assert_eq!(format!("{:?}", Value::from_object(Squares(2))), "[0, 1]");
    assert_eq!(format!("{:?}", Value::from_object(Greeter)), "Greeter");
    let shown = [
        Enumerator::NonEnumerable,
        Enumerator::Empty,
        Enumerator::Seq(2),
        Enumerator::Values(vec![Value::from(1)]),
        Enumerator::Iter(Box::new(std::iter::empty())),
    ]
    .map(|enumerator| format!("{enumerator:?}"));
    assert_eq!(
        shown,
        [
            "NonEnumerable",
            "Empty",
            "Seq(2)",
            "Values([1])",
            "Iter(..)"
        ]
    );
}

#[test]
fn a_loop_nested_past_five_hundred_is_refused() {
    let deep = (0..600).fold(Value::from(vec![1]), |inner, _| Value::from(vec![inner]));
    let error = refused(
        "{% for x in v recursive %}{% if x is sequence %}{{ loop(x) }}{% endif %}{% endfor %}",
        context(&[("v", deep)]),
    );
    assert!(
        error.to_string().contains("recursion limit"),
        "{}",
        atomos_error::said(&error)
    );
}

/// `piece` written for each number from 0 to 19, one after another.
fn twenty(piece: impl Fn(usize) -> String) -> String {
    (0..20).map(piece).collect()
}

#[test]
fn a_frame_with_many_variables_keeps_them_as_one_with_few() {
    // A frame keeps its first sixteen variables in a list and the rest in a
    // tree; twenty cross that, at the top and in a loop's turns. What is
    // expected here is Jinja2's answer.
    let sets = twenty(|n| format!("{{% set v{n} = {n} %}}"));
    let reads = twenty(|n| format!("{{{{ v{n} }}}},"));
    assert_eq!(
        rendered(
            &format!("{sets}{{% set v3 = 'again' %}}{reads}"),
            context(&[])
        ),
        "0,1,2,again,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,"
    );
    let each_turn = twenty(|n| format!("{{% set a{n} = i * {n} %}}"));
    assert_eq!(
        rendered(
            &format!(
                "{{% for i in range(3) %}}{each_turn}{{{{ a1 }}}}/{{{{ a19 }}}} {{% endfor %}}"
            ),
            context(&[])
        ),
        "0/0 1/19 2/38 "
    );
    // What one turn sets, the next does not see.
    let first_turn = twenty(|n| format!("{{% if i == 0 %}}{{% set b{n} = {n} %}}{{% endif %}}"));
    assert_eq!(
        rendered(
            &format!(
                "{{% for i in range(2) %}}{first_turn}{{{{ b0 is defined }}}}/{{{{ b19 is defined }}}} {{% endfor %}}"
            ),
            context(&[])
        ),
        "True/True False/False "
    );
}

#[test]
fn a_loop_keeps_the_items_around_wherever_its_body_may_ask_for_them() {
    // A loop looks an item ahead only where its body may ask `loop` for
    // `previtem` or `nextitem`: by name, by subscript, through another name
    // or a filter, or from a loop nested inside. Each answer is Jinja2's.
    let cases = [
        (
            "{% for x in 'abc' %}{{ loop.index }}{{ loop.last }} {% endfor %}",
            "1False 2False 3True ",
        ),
        (
            "{% for x in 'abc' %}{{ loop.previtem is defined and loop.previtem }}\
             {{ loop.nextitem is defined and loop.nextitem }} {% endfor %}",
            "Falseb ac bFalse ",
        ),
        (
            "{% for x in 'abc' %}{{ loop['nextitem'] is defined and loop['nextitem'] }} {% endfor %}",
            "b c False ",
        ),
        (
            "{% for x in 'abc' %}{% set l = loop %}{{ l.nextitem is defined and l.nextitem }} {% endfor %}",
            "b c False ",
        ),
        (
            "{% for x in 'abc' %}{{ loop|attr('previtem') is defined and loop|attr('previtem') }} {% endfor %}",
            "False a b ",
        ),
        (
            "{% for x in 'ab' %}{% for y in 'cd' %}{{ loop.nextitem is defined and loop.nextitem }}\
             {% endfor %}{{ loop.index }} {% endfor %}",
            "dFalse1 dFalse2 ",
        ),
        (
            "{% for x in 'abc' %}{{ loop.cycle('o', 'e') }}{{ loop.changed(x) }} {% endfor %}",
            "oTrue eTrue oTrue ",
        ),
    ];
    for (template, expected) in cases {
        assert_eq!(rendered(template, context(&[])), expected, "{template}");
    }
}

#[test]
fn printing_a_value_writes_it_as_it_streams() {
    // A list holding one list a hundred thousand times prints far past the
    // bound on the output, which stops it rather than memory.
    let inner = Value::from(vec![Value::from("x"); 1000]);
    let outer = Value::from(vec![inner; 100_000]);
    let error = refused("{{ v }}", context(&[("v", outer.clone())]));
    assert!(
        error.to_string().contains("16\u{a0}MiB"),
        "{}",
        atomos_error::said(&error)
    );
    let error = refused("{{ v|string }}", context(&[("v", outer)]));
    assert!(
        error.to_string().contains("16\u{a0}MiB"),
        "{}",
        atomos_error::said(&error)
    );
}

struct Counting(usize);

impl fmt::Write for Counting {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.0 += s.len();
        Ok(())
    }
}

#[test]
fn a_value_displays_without_a_render() {
    let mut counted = Counting(0);
    fmt::write(&mut counted, format_args!("{}", Value::from(vec![1, 2, 3])))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(counted.0, "[1, 2, 3]".len());
}

#[test]
fn every_kind_has_a_name() {
    let names = [
        (ValueKind::Undefined, "undefined"),
        (ValueKind::None, "none"),
        (ValueKind::Bool, "bool"),
        (ValueKind::Number, "number"),
        (ValueKind::String, "string"),
        (ValueKind::Seq, "sequence"),
        (ValueKind::Map, "map"),
        (ValueKind::Iterable, "iterator"),
        (ValueKind::Plain, "plain object"),
        (ValueKind::Invalid, "invalid value"),
    ];
    for (kind, name) in names {
        assert_eq!(kind.to_string(), name);
    }
}

#[test]
fn an_error_held_in_a_value_reaches_every_filter_that_reads_it() {
    let broken = Value::from(Error::new(ErrorKind::InvalidOperation, "broken on purpose"));
    for template in [
        "{{ v|int }}",
        "{{ v|float }}",
        "{% if [v]|first %}{% endif %}",
        "{{ [v]|first }}",
    ] {
        let error = refused(template, context(&[("v", broken.clone())]));
        assert_eq!(error.detail(), Some("broken on purpose"), "{template}");
    }
}

#[test]
fn text_hashes_alike_however_it_is_held() {
    // Up to 22 bytes inline, past that on the heap: the same text either way.
    let short = Value::from("abc");
    let long = Value::from("x".repeat(40));
    let built = Value::from(format!("{}{}", "x".repeat(20), "x".repeat(20)));
    assert_eq!(long, built);
    let hashed: std::collections::HashSet<Value> =
        [short.clone(), long, built, short].into_iter().collect();
    assert_eq!(hashed.len(), 2);
    // Numbers past an i128, and floats, hash as the numbers they equal.
    let hashed: std::collections::HashSet<Value> = [
        Value::from(u128::MAX),
        Value::from(2f64.powi(127)),
        Value::from(1u128 << 127),
        Value::from(0.5),
        Value::from(1e300),
        Value::from(()),
        Value::from(vec![1, 2]),
        Value::from(vec![1.0, 2.0]),
    ]
    .into_iter()
    .collect();
    assert_eq!(hashed.len(), 6, "{hashed:?}");
}

#[test]
fn a_large_table_is_asked_by_key_as_a_small_one() {
    // Past twelve entries a key is looked up; below, searched; with long
    // keys held on the heap either way.
    for size in [3usize, 30] {
        let table: Value = (0..size)
            .map(|n| (Value::from(format!("key-number-{n:030}")), Value::from(n)))
            .collect();
        let template = format!(
            "{{{{ t['key-number-{:030}'] }}}}|{{{{ t|length }}}}",
            size - 1
        );
        assert_eq!(
            rendered(&template, context(&[("t", table)])),
            format!("{}|{size}", size - 1)
        );
    }
}

#[test]
fn objects_reverse_as_what_they_are() {
    let vars = context(&[
        ("t", Value::from_object(Table)),
        ("n", Value::from_object(Nothing)),
        ("s", Value::from_object(Stream)),
        ("g", Value::from_object(Greeter)),
    ]);
    assert_eq!(
        rendered(
            "{{ t|reverse|list }}|{{ n|reverse|list }}|{{ s|reverse|list }}|{{ s }}",
            vars.clone()
        ),
        "['b', 'a']|[]|[3, 2, 1]|[1, 2, 3]"
    );
    assert_eq!(
        refused("{{ g|reverse }}", vars).kind(),
        ErrorKind::InvalidOperation
    );
}

// --- what no template may build ------------------------------------------------

#[test]
fn a_namespace_cannot_hold_itself() {
    // Found by fuzzing: printing one that did took its own lock twice and
    // never finished; and anything walking it would walk without end.
    for template in [
        "{% set ns = namespace(v=0) %}{% set ns.v = ns %}",
        "{% set ns = namespace(v=0) %}{% set ns.v = [1, [ns]] %}",
        "{% set ns = namespace(v=0) %}{% set ns.v = {'k': ns} %}",
        "{% set a = namespace() %}{% set b = namespace(x=a) %}{% set a.y = b %}",
        "{% set ns = namespace(v=0) %}{% for i in [1] %}{% set ns.v = ns, i %}{% endfor %}",
    ] {
        let error = refused(template, Value::from(()));
        assert!(
            error.to_string().contains("cannot hold itself"),
            "{template}: {}",
            atomos_error::said(&error)
        );
    }
    // One namespace inside another prints, both of them.
    assert_eq!(
        rendered(
            "{% set a = namespace(x=1) %}{% set b = namespace(a=a) %}{{ b }}",
            Value::from(())
        ),
        "<Namespace {'a': <Namespace {'x': 1}>}>"
    );
}

#[test]
fn a_range_past_a_machine_word_is_walked_as_one_within_it() {
    // A range whose numbers or step leave an i64 is walked in i128, the rest
    // in i64; the two agree, and with Jinja2, whose answers these are.
    let cases = [
        (
            "{% for n in range(2**63 - 2, 2**63 + 1) %}{{ n }} {% endfor %}",
            "9223372036854775806 9223372036854775807 9223372036854775808 ",
        ),
        (
            "{% for n in range(-2**63 + 1, -2**63 - 2, -1) %}{{ n }} {% endfor %}",
            "-9223372036854775807 -9223372036854775808 -9223372036854775809 ",
        ),
        (
            "{% for n in range(0, 10**30, 3 * 10**29) %}{{ n }} {% endfor %}",
            "0 300000000000000000000000000000 600000000000000000000000000000 \
             900000000000000000000000000000 ",
        ),
        ("{% for n in range(5, 6, 10**30) %}{{ n }}{% endfor %}", "5"),
        ("{{ range(10, 0, -3)[2] }}", "4"),
        ("{{ range(10, 0, -3)|list }}", "[10, 7, 4, 1]"),
    ];
    for (template, expected) in cases {
        assert_eq!(rendered(template, context(&[])), expected, "{template}");
    }
}

#[test]
fn batches_and_slices_make_no_list_past_the_bound() {
    // A batch holds the items there are: however large `count`, without
    // filling it makes nothing more. Filled out to more than a list may hold,
    // or sliced into that many, it is refused -- before memory, not after.
    // The answers that are not refusals are Jinja2's.
    let cases = [
        ("{{ [1, 2, 3]|batch(900000)|list }}", "[[1, 2, 3]]"),
        (
            "{{ [1, 2, 3, 4, 5]|batch(2, 0)|list }}",
            "[[1, 2], [3, 4], [5, 0]]",
        ),
        ("{{ [1, 2, 3, 4]|batch(2, 0)|list }}", "[[1, 2], [3, 4]]"),
        ("{{ []|batch(3, 0)|list }}", "[]"),
        ("{{ [1]|slice(100000)|list|length }}", "100000"),
    ];
    for (template, expected) in cases {
        assert_eq!(rendered(template, context(&[])), expected, "{template}");
    }
    for template in ["{{ [1]|batch(100001, 0) }}", "{{ [1]|slice(100001) }}"] {
        let error = refused(template, context(&[]));
        assert!(
            error.to_string().contains("more than 100000 items"),
            "{template}: {}",
            atomos_error::said(&error)
        );
    }
}

#[test]
fn what_going_through_an_object_makes_is_never_taken_for_what_was_walked() {
    // The depth of a value is walked object by object, each known by where it
    // is. An object gone through makes its items afresh, and once the walk had
    // let one go, the next one made could be where it had been -- and was
    // taken for it: a hundred deep counted as one, and the work paid for
    // depending on where the allocator put things (found by fuzzing).
    let vars = context(&[
        ("shallow", Value::from_object(Fresh(1))),
        ("deep", Value::from_object(Fresh(100))),
        ("middling", Value::from_object(Fresh(50))),
    ]);
    let error = refused("{{ [shallow, deep]|length }}", vars.clone());
    assert!(
        error.to_string().contains("nested more than 100 deep"),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(rendered("{{ [shallow, middling]|length }}", vars), "2");
}

#[test]
fn a_value_nested_past_a_hundred_is_refused() {
    // Printing, comparing and letting go of a value walk it a frame a
    // level: a value built deeper ran them out of stack. Brackets written
    // out reach the parser's own bound first; a loop and a chain do not.
    let deepen = |times: usize| {
        format!(
            "{{% set ns = namespace(l=[]) %}}{{% for i in range({times}) %}}\
             {{% set ns.l = [ns.l] %}}{{% endfor %}}{{{{ ns.l|length }}}}"
        )
    };
    for template in [
        deepen(200),
        format!("{{{{ [1]{} }}}}", "|batch(1)".repeat(120)),
    ] {
        let error = refused(&template, Value::from(()));
        assert!(
            error.to_string().contains("nested more than 100 deep"),
            "{template}: {}",
            atomos_error::said(&error)
        );
    }
    // An empty list wrapped ninety-nine times is a hundred deep, allowed;
    // once more is not.
    assert_eq!(rendered(&deepen(99), Value::from(())), "1");
    assert!(
        refused(&deepen(100), Value::from(()))
            .to_string()
            .contains("100 deep")
    );
}

#[test]
fn a_target_in_brackets_past_the_parser_s_bound_is_a_syntax_error() {
    // What a loop or a `set` assigns to may be bracketed, and each bracket
    // was a frame of the parser's: tens of thousands of them ran it out of
    // stack (found by fuzzing). Bounded as an expression's brackets are.
    let environment = Environment::new();
    for depth in [151, 30_000] {
        for template in [
            format!(
                "{{% for {}x{} in [1] %}}{{% endfor %}}",
                "(".repeat(depth),
                ")".repeat(depth)
            ),
            format!(
                "{{% set {}x{} = 1 %}}",
                "(".repeat(depth),
                ")".repeat(depth)
            ),
        ] {
            let error = environment
                .template_from_named_str("deep", &template)
                .expect_err("too deep");
            assert_eq!(
                error.kind(),
                ErrorKind::SyntaxError,
                "{depth}: {}",
                atomos_error::said(&error)
            );
        }
    }
    assert_eq!(
        rendered(
            &format!(
                "{{% for {}x{} in [7] %}}{{{{ x }}}}{{% endfor %}}",
                "(".repeat(100),
                ")".repeat(100)
            ),
            context(&[])
        ),
        "7"
    );
}

/// Each link of a chain nests what it applies to one level deeper in the
/// tree, which what compiles and drops it walks a frame or a few a level:
/// the template, its emission, the name and 997 links are the tree's
/// thousand levels, and compile; a link more is refused with a syntax error
/// at its place. So too a chain in a block's head -- whose innermost filter
/// applies to nothing, a level less -- and in what `set` sets, which the
/// parser reads as flat as any (each nested twenty thousand deep overflowed
/// 2 MiB of stack before, measurement 0546). Signs and `not` nest the parser
/// itself, and stop at its own bound.
///
/// Verifies: REQ-TEMPLATE-6. Technique: boundary. Oracle: specification.
#[test]
fn a_chain_a_level_past_the_tree_s_bound_is_a_syntax_error_at_its_place() {
    let values = context(&[("x", Value::from(1)), ("t", Value::from(true))]);
    let chain = |(before, link, after): (&str, &str, &str), links: usize| {
        format!("{before}{}{after}", link.repeat(links))
    };
    let operators = ("{{ x", " + 1", " }}");
    assert_eq!(rendered(&chain(operators, 997), values.clone()), "998");
    // Each form, the links that make it the tree's thousand levels, and its
    // text before, of and after a link. In a block's head the innermost
    // filter applies to nothing and is a level less.
    let forms = [
        ("operators", 997, operators),
        ("lookups", 997, ("{{ x", ".a", " }}")),
        ("filters", 997, ("{{ x", "|abs", " }}")),
        ("tests", 997, ("{{ x", " is defined", " }}")),
        (
            "a block's filters",
            997,
            ("{% filter ", "abs|", "abs %}1{% endfilter %}"),
        ),
        (
            "a set block's filters",
            997,
            ("{% set a | ", "abs|", "abs %}1{% endset %}"),
        ),
        (
            "what set sets",
            997,
            ("{% set ns = namespace(a=1) %}{% set ns", ".a", " = 1 %}"),
        ),
    ];
    for (form, at, text) in forms {
        // At the bound, the render's own refusals aside, it is read.
        if let Err(error) = render(&chain(text, at), values.clone()) {
            assert_ne!(
                error.kind(),
                ErrorKind::SyntaxError,
                "{form}: {}",
                atomos_error::said(&error)
            );
        }
        let error = refused(
            &format!("\n\n{}\n\n{{{{ x }}}}", chain(text, at + 1)),
            values.clone(),
        );
        assert_eq!(error.kind(), ErrorKind::SyntaxError, "{form}");
        assert_eq!(error.line(), Some(3), "{form}");
        assert!(
            error
                .to_string()
                .contains("nests more than 1000 levels deep"),
            "{form}: {}",
            atomos_error::said(&error)
        );
    }
    for template in [
        format!("{{{{ {}1 }}}}", "-".repeat(200)),
        format!("{{{{ {}1 }}}}", "not ".repeat(200)),
    ] {
        let error = refused(&template, Value::from(()));
        assert_eq!(error.kind(), ErrorKind::SyntaxError);
        assert!(
            error.to_string().contains("recursion limits"),
            "{}",
            atomos_error::said(&error)
        );
    }
}

/// A nesting too deep is refused on the line it nests too deep on, where its
/// deepest leaf is -- not where the block around it begins, nor where reading
/// it ended -- however many lines it spans and whatever follows it: a chain
/// a level past the tree's bound on line 40 inside an `if` opened on line 1,
/// and one inside a hundred blocks, each opened on a line of its own.
///
/// Verifies: REQ-TEMPLATE-6, REQ-TEMPLATE-7. Technique: boundary. Oracle: specification. Escape: ESC-19.
#[test]
fn a_nesting_spread_over_lines_is_refused_on_the_line_it_nests_too_deep() {
    let values = context(&[("x", Value::from(1)), ("t", Value::from(true))]);
    // The template, the `if`, the emission and `x`, and 997 filters.
    let under_one = format!(
        "{{% if t %}}{}{{{{ x{} }}}}\n{{% endif %}}\n\n{{{{ x }}}}\n",
        "\n".repeat(39),
        "|abs".repeat(997)
    );
    // The template, a hundred `if`s, the emission and `x`, and 898 filters.
    let under_a_hundred = format!(
        "{}{{{{ x{} }}}}{}\n{{{{ x }}}}\n",
        "{% if t %}\n".repeat(100),
        "|abs".repeat(898),
        "{% endif %}\n".repeat(100)
    );
    for (template, line) in [(under_one, 40), (under_a_hundred, 101)] {
        let error = refused(&template, values.clone());
        assert_eq!(error.kind(), ErrorKind::SyntaxError);
        assert_eq!(error.line(), Some(line), "{}", atomos_error::said(&error));
        assert!(
            error
                .to_string()
                .contains("nests more than 1000 levels deep"),
            "{}",
            atomos_error::said(&error)
        );
    }
}

/// What is made of constants alone the parser folds as it reads it, so a
/// chain of constants is one level deep however long it is: it compiles.
///
/// Verifies: REQ-TEMPLATE-6, REQ-TEMPLATE-2. Technique: boundary. Oracle: specification.
#[test]
fn a_chain_of_constants_is_folded_to_one_level_whatever_its_length() {
    let sum = format!("{{{{ 1{} }}}}", " + 1".repeat(5000));
    assert_eq!(rendered(&sum, Value::from(())), "5001");
}

/// `trim` with more characters than it looks through one after another:
/// ASCII, the first plane and past it, each taken away from both ends, as
/// Python's `str.strip` takes them; and with a few.
#[test]
fn trim_takes_away_many_characters_as_python_strips_them() {
    assert_eq!(
        rendered(
            "{{ 'x\u{e9}\u{1f600}ab\u{e9}x'|trim('0123456789\u{e9}\u{1f600}x') }}",
            Value::from(())
        ),
        "ab"
    );
    assert_eq!(
        rendered(
            "{{ 'x\u{3a3}a\u{1f600}'|trim('\u{1f600}\u{3a3}x') }}",
            Value::from(())
        ),
        "a"
    );
}

#[test]
fn a_chain_of_table_merges_stays_flat() {
    // Merged tables are taken apart as they are merged again: a loop of
    // merges would otherwise nest as deep as it ran. Three hundred, past the
    // hundred levels a value may nest: each merge stored is walked key by
    // key, each key looked up in each table in turn, every comparison paid
    // for -- some nine million fuel for three hundred, and more than the
    // default fuel for five hundred.
    let template = "{% set ns = namespace(d={'k0': 0}) %}{% for i in range(300) %}\
         {% set ns.d = ns.d|chain({'k' ~ i: i}) %}{% endfor %}{{ ns.d|length }}|{{ ns.d.k299 }}";
    assert_eq!(rendered(template, Value::from(())), "300|299");
}

/// Safe text joined to plain text is held to the bound on text as it is
/// joined, the plain part counted as it is escaped: four bytes an `<` past
/// 16 MiB is refused, as long a text that is all safe made.
///
/// Verifies: REQ-TEMPLATE-5. Technique: boundary. Oracle: specification.
#[test]
fn safe_text_joined_is_held_to_the_bound_on_text() {
    let joined = |plain: &str| {
        format!("{{% set m = ('a' * 8388608)|safe %}}{{{{ (m + '{plain}' * 2097152)|length }}}}")
    };
    // 8 MiB safe, and 2 Mi plain `<`, escaped to 8 MiB: the bound itself.
    assert_eq!(rendered(&joined("<"), Value::from(())), "16777216");
    let error = refused(&joined("<a"), Value::from(()));
    assert!(
        error.to_string().contains("MiB"),
        "{}",
        atomos_error::said(&error)
    );
}

/// An item that failed to be made, looked for in a list, is refused even
/// where the list is empty and nothing is compared to it, and so is one
/// compared: the error it holds is said, never answered as not found or
/// unequal.
///
/// Verifies: REQ-TEMPLATE-8. Technique: partition. Oracle: specification.
#[test]
fn a_failed_item_looked_for_is_refused() {
    for template in [
        "{{ (1|chain([1]))|first in [] }}",
        "{{ (1|chain([1]))|first is in [] }}",
        "{{ (1|chain([1]))|first == 1 }}",
    ] {
        let error = refused(template, Value::from(()));
        assert!(!error.to_string().is_empty(), "{template}");
    }
}

/// A literal list or table of one item past the bound is refused, and one
/// at the bound made -- of constants, which the parser folds, and with a
/// name among them, which the render builds.
///
/// Verifies: REQ-TEMPLATE-9. Technique: boundary. Oracle: specification.
#[test]
fn a_literal_is_held_to_the_bound_on_a_list_s_items() {
    let list = |first: &str, items: usize| {
        format!("{{{{ [{first}{}]|length }}}}", ", 0".repeat(items - 1))
    };
    let table = |first: &str, pairs: usize| {
        let rest = (1..pairs).fold(String::new(), |mut rest, key| {
            write!(rest, ", {key}: 0").expect("a string takes what is written");
            rest
        });
        format!("{{{{ {{{first}: 0{rest}}}|length }}}}")
    };
    for first in ["0", "n"] {
        assert_eq!(
            rendered(&list(first, 100_000), context(&[("n", Value::from(0))])),
            "100000"
        );
        let error = refused(&list(first, 100_001), context(&[("n", Value::from(0))]));
        assert!(
            error.to_string().contains("100000 items"),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(
            rendered(&table(first, 100_000), context(&[("n", Value::from(-1))])),
            "100000"
        );
        let error = refused(&table(first, 100_001), context(&[("n", Value::from(-1))]));
        assert!(
            error.to_string().contains("100000 items"),
            "{}",
            atomos_error::said(&error)
        );
    }
}

#[test]
fn what_is_reversed_is_gathered_within_the_bound_on_a_list() {
    // What gives its items one after another is gathered before it is
    // reversed -- by the filter, or by a slice that steps backwards -- into a
    // list held to the bound as any list made is: it was gathered whole,
    // however long.
    assert_eq!(
        rendered("{{ ([1]|chain(range(5)))|reverse|list }}", Value::from(())),
        "[4, 3, 2, 1, 0, 1]"
    );
    assert_eq!(
        rendered("{{ ([1]|chain(range(5)))[::-2]|list }}", Value::from(())),
        "[4, 2, 0]"
    );
    for template in [
        "{{ (range(100000)|chain([1]))|reverse|first }}",
        "{{ (range(100000)|chain([1]))[::-1]|first }}",
    ] {
        let error = refused(template, Value::from(()));
        assert!(
            error.to_string().contains("100000 items"),
            "{template}: {}",
            atomos_error::said(&error)
        );
    }
}

// --- what a template's shape costs: depth, folding, lines -------------------

/// The stack a template is compiled and rendered on in these tests: more
/// than twice what the deepest template the bounds allow needs in release
/// and in the tests' build -- at most 352 KiB in release, 368 KiB in the fuzz
/// targets' replay build and 460 KiB in AFL's, 148 nested calls
/// ([measurement 0546] on build VMs, 2026-12-30) -- and half of what a
/// thread of Rust's has.
///
/// [measurement 0546]: ../../../docs/measurements/0546-the-template-engine-s-depth.md
const SMALL_STACK: usize = 1 << 20;

/// `work` on a thread of its own with [`SMALL_STACK`] bytes of stack, its
/// panic the test's: a stack that overflows aborts the whole process, so the
/// test passes only where nothing ran out.
fn on_a_small_stack(work: impl FnOnce() + Send) {
    std::thread::scope(|scope| {
        let run = std::thread::Builder::new()
            .stack_size(SMALL_STACK)
            .spawn_scoped(scope, work)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        if let Err(panic) = run.join() {
            std::panic::resume_unwind(panic);
        }
    });
}

/// A chain of `elif` of any length nests nothing: a hundred thousand
/// branches -- 1.7 MB of template, where a chain nested in `else`s aborted a
/// main thread's 8 MiB (archreview r30) -- compile and render on a small
/// stack, the branch taken the first whose test is true.
///
/// Verifies: REQ-TEMPLATE-6. Technique: boundary. Oracle: specification.
#[test]
fn an_elif_chain_of_any_length_compiles_and_renders_on_a_small_stack() {
    on_a_small_stack(|| {
        let branches = (1..100_000).fold(String::new(), |mut branches, branch| {
            write!(branches, "{{% elif n == {branch} %}}{branch}")
                .expect("a string takes what is written");
            branches
        });
        let source = format!("{{% if n == 0 %}}0{branches}{{% else %}}none{{% endif %}}");
        for (n, taken) in [(0, "0"), (1, "1"), (99_999, "99999"), (100_000, "none")] {
            assert_eq!(rendered(&source, context(&[("n", Value::from(n))])), taken);
        }
    });
}

/// A chain of `if` expressions -- each `else` holding the next, or each
/// tested again -- is held to the tree's bound as every chain is: a
/// thousand levels, the template's, its emission's and the last operand's
/// among them, so 997 `if`s, which compile and render on a small stack; one
/// more is refused with a syntax error, never a stack that overflows.
///
/// Verifies: REQ-TEMPLATE-6. Technique: boundary. Oracle: specification.
#[test]
fn a_chain_of_if_expressions_is_held_to_the_tree_s_bound() {
    on_a_small_stack(|| {
        let values = context(&[("z", Value::from(false)), ("t", Value::from(true))]);
        let nested = |links: usize| format!("{{{{ {}1 }}}}", "0 if z else ".repeat(links));
        let chained = |links: usize| format!("{{{{ 1{} }}}}", " if t".repeat(links));
        for (form, chain) in [
            ("nested", &nested as &dyn Fn(usize) -> String),
            ("chained", &chained),
        ] {
            assert_eq!(rendered(&chain(997), values.clone()), "1", "{form}");
            let error = refused(&chain(998), values.clone());
            assert_eq!(error.kind(), ErrorKind::SyntaxError, "{form}");
            assert!(
                error
                    .to_string()
                    .contains("nests more than 1000 levels deep"),
                "{form}: {}",
                atomos_error::said(&error)
            );
        }
    });
}

/// The deepest template of each kind the parser's bounds allow compiles,
/// renders and is dropped on a small stack: brackets, lists, calls and a
/// filter's arguments nested as deep as they may be, statements and loops
/// as deep, chains of operators and filters as long, and the two bounds
/// together -- a filter's arguments as deep as the parser goes, holding
/// `if` expressions to the tree's bound, the deepest mix measured (544 KiB
/// of a release build's stack before such a chain was read in a loop,
/// measurement 0546), and statements as deep holding a chain.
///
/// Verifies: REQ-TEMPLATE-6. Technique: boundary. Oracle: invariant.
#[test]
fn the_deepest_template_the_bounds_allow_runs_on_a_small_stack() {
    on_a_small_stack(|| {
        let values = context(&[
            ("t", Value::from(true)),
            ("z", Value::from(false)),
            ("x", Value::from(1)),
        ]);
        // Calls nested as deep as they may be compile; the innermost is
        // then the render's first refusal, a function nobody gave.
        let calls = format!("{{{{ {}1{} }}}}", "f(".repeat(148), ")".repeat(148));
        assert_eq!(
            refused(&calls, values.clone()).kind(),
            ErrorKind::UnknownFunction
        );
        for (template, answer) in [
            (
                format!("{{{{ {}1{} }}}}", "(".repeat(74), ")".repeat(74)),
                "1",
            ),
            (
                format!("{{{{ {}1{} }}}}", "1|default(".repeat(148), ")".repeat(148)),
                "1",
            ),
            (
                format!("{{{{ ({}1{})|length }}}}", "[".repeat(73), "]".repeat(73)),
                "1",
            ),
            (
                format!("{}x{}", "{% if t %}".repeat(149), "{% endif %}".repeat(149)),
                "x",
            ),
            (
                format!(
                    "{}x{}",
                    "{% for i in [1] %}".repeat(140),
                    "{% endfor %}".repeat(140)
                ),
                "x",
            ),
            (format!("{{{{ x{} }}}}", " + 0".repeat(997)), "1"),
            (format!("{{{{ -1{} }}}}", "|abs".repeat(997)), "1"),
            (
                format!(
                    "{{{{ {}{}x{} }}}}",
                    "x|default(".repeat(148),
                    "0 if z else ".repeat(849),
                    ")".repeat(148)
                ),
                "1",
            ),
            (
                format!(
                    "{}{{{{ x{} }}}}{}",
                    "{% if t %}".repeat(148),
                    "|abs".repeat(849),
                    "{% endif %}".repeat(148)
                ),
                "1",
            ),
        ] {
            assert_eq!(
                rendered(&template, values.clone()),
                answer,
                "{template:.60}"
            );
        }
    });
}

/// What constant folding leaves to the render, the render works out as
/// folding would have: a thousand and ninety-nine values of a kibibyte,
/// past the mebibyte a template's folding makes.
///
/// Verifies: REQ-TEMPLATE-2. Technique: boundary. Oracle: specification.
#[test]
fn what_folding_leaves_to_the_render_renders_alike() {
    let output = rendered(&"{{ 'a' * 1024 }}".repeat(1100), Value::from(()));
    assert_eq!(output, "a".repeat(1100 * 1024));
}

/// An error names the line it is on, past the 65,535 lines a count of 16
/// bits holds, which a template of 16 MiB has room for many times over:
/// at that count, one past it, and further on -- an undefined name and a
/// syntax error alike.
///
/// Verifies: REQ-TEMPLATE-7. Technique: boundary. Oracle: specification.
#[test]
fn an_error_names_its_line_past_sixty_five_thousand_lines() {
    for line in [65_535, 65_536, 70_001] {
        let above = "\n".repeat(line - 1);
        for (template, kind) in [
            (
                format!("{above}{{{{ nobody }}}}"),
                ErrorKind::UndefinedError,
            ),
            (format!("{above}{{{{ 1 + }}}}"), ErrorKind::SyntaxError),
        ] {
            let error = refused(&template, Value::from(()));
            assert_eq!(error.kind(), kind);
            assert_eq!(error.line(), Some(line), "{kind:?} on line {line}");
        }
    }
}

/// A table object that knows how many keys it has only by going through
/// them.
#[derive(Debug)]
struct Sparse;

impl Object for Sparse {
    fn get_value(self: &Arc<Self>, key: &Value) -> Option<Value> {
        match key.as_str()? {
            "a" => Some(Value::from(1)),
            "b" => Some(Value::from(2)),
            _ => None,
        }
    }

    fn enumerate(self: &Arc<Self>) -> Enumerator {
        Enumerator::Iter(Box::new(
            ["a", "z", "b"]
                .into_iter()
                .filter(|key| *key != "z")
                .map(Value::from),
        ))
    }
}

/// A table that does not say how many keys it has equals a table as Python's
/// dicts are equal: its keys counted by going through them, then each pair
/// compared -- equal where both match, unequal where the counts or a value
/// differ.
///
/// Verifies: REQ-TEMPLATE-8. Technique: partition. Oracle: specification
/// (Python's `dict.__eq__`).
#[test]
fn a_table_of_unknown_length_equals_a_table_by_its_pairs() {
    let vars = context(&[("s", Value::from_object(Sparse))]);
    assert_eq!(
        rendered(
            "{{ s == {'a': 1, 'b': 2} }}|{{ s == {'a': 1} }}|{{ s == {'a': 1, 'b': 3} }}",
            vars
        ),
        "True|False|False"
    );
}

/// Items counted down, which answers its last item by name itself.
#[derive(Debug)]
struct Countdown;

impl Object for Countdown {
    fn repr(self: &Arc<Self>) -> ObjectRepr {
        ObjectRepr::Iterable
    }

    fn get_value(self: &Arc<Self>, key: &Value) -> Option<Value> {
        (key.as_str() == Some("last")).then(|| Value::from(1))
    }

    fn enumerate(self: &Arc<Self>) -> Enumerator {
        Enumerator::Iter(Box::new((1..=3).rev().map(Value::from)))
    }
}

/// An item of something to go through is first asked of the object itself,
/// and only where it has no answer taken as the item at that place.
///
/// Technique: partition. Oracle: specification (`Value::get_item_opt`).
#[test]
fn an_iterable_answers_an_item_itself_before_it_is_gone_through() {
    let countdown = Value::from_object(Countdown);
    assert_eq!(
        countdown.get_item(&Value::from("last")).ok(),
        Some(Value::from(1))
    );
    assert_eq!(
        countdown.get_item(&Value::from(0)).ok(),
        Some(Value::from(3))
    );
    assert_eq!(
        rendered("{{ c['last'] }}|{{ c[0] }}", context(&[("c", countdown)])),
        "1|3"
    );
}

/// A plain object that says in its own words which method it does not have.
#[derive(Debug)]
struct Picky;

impl Object for Picky {
    fn repr(self: &Arc<Self>) -> ObjectRepr {
        ObjectRepr::Plain
    }

    fn call_method(
        self: &Arc<Self>,
        _: &State<'_, '_>,
        method: &str,
        _: &[Value],
    ) -> Result<Value, Error> {
        Err(Error::new(
            ErrorKind::UnknownMethod,
            format!("a picky object answers no {method}"),
        ))
    }
}

/// An object that refuses a method in its own words is refused in them; one
/// that gives none is refused in the engine's.
///
/// Technique: partition. Oracle: specification (`Object::call_method`).
#[test]
fn a_method_an_object_refuses_in_its_own_words_is_refused_in_them() {
    let own = refused(
        "{{ p.whisper() }}",
        context(&[("p", Value::from_object(Picky))]),
    );
    assert_eq!(own.kind(), ErrorKind::UnknownMethod);
    assert_eq!(own.detail(), Some("a picky object answers no whisper"));
    let engine_s = refused(
        "{{ g.whisper() }}",
        context(&[("g", Value::from_object(Greeter))]),
    );
    assert_eq!(engine_s.kind(), ErrorKind::UnknownMethod);
    assert_eq!(
        engine_s.detail(),
        Some("plain object has no method named whisper")
    );
}

/// An item of an undefined value is refused as undefined: there is nothing
/// to take it from.
///
/// Technique: partition. Oracle: specification (`Value::get_item`'s
/// errors).
#[test]
fn an_item_of_an_undefined_value_is_refused_as_undefined() {
    let refused = Value::default()
        .get_item(&Value::from(0))
        .expect_err("undefined has no items");
    assert_eq!(refused.kind(), ErrorKind::UndefinedError);
}
