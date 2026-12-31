// SPDX-License-Identifier: Apache-2.0

//! A package's rules file held to the declarative forms: each translated as
//! polkit would answer it, and anything else refused where it stands.

use atomos_authority_model::action::Implicit;
use atomos_authority_model::script::{DEEPEST, Error, LONGEST, MOST, Translated, read};
use proptest::prelude::*;

/// A rule function of `body`.
fn rule(body: &str) -> String {
    format!("polkit.addRule(function(action, subject) {{ {body} }});")
}

/// `condition` answered `result`.
fn when(condition: &str, result: &str) -> String {
    rule(&format!(
        "if ({condition}) {{ return polkit.Result.{result}; }}"
    ))
}

fn translated(text: &str) -> Vec<Translated> {
    read(text.as_bytes()).unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)))
}

fn refused(text: &str) -> String {
    atomos_error::said(&read(text.as_bytes()).expect_err("refused"))
}

/// `action` exactly, for nobody in particular, answered `yes`.
fn plain(action: &str) -> Translated {
    Translated {
        action: action.to_owned(),
        prefix: false,
        user: None,
        group: None,
        local: false,
        active: false,
        implicit: Implicit::Yes,
    }
}

/// Verifies: REQ-SEC-8. Every declarative form Debian's packages write is
/// translated as polkit answers it: `==` and `===`, `local` and `active`
/// alone or compared with `true`, a group by `isInGroup` with or without a
/// space, an action's beginning by `indexOf`, a body braced or not, every
/// result, and `NOT_HANDLED` as no rule. Technique: one case per form.
/// Oracle: polkit(8), "AUTHORIZATION RULES", and the forms of trusteddialog
/// section 5.2.
#[test]
fn each_declarative_form_is_translated_as_polkit_answers_it() {
    assert_eq!(
        translated(&when("action.id == \"a.b\"", "YES")),
        [plain("a.b")]
    );
    assert_eq!(
        translated(&when(
            "action.id === \"a.b\" && subject.local === true && subject.active == true \
             && subject.isInGroup (\"g\") && subject.user == 'u'",
            "AUTH_ADMIN_KEEP"
        )),
        [Translated {
            user: Some("u".to_owned()),
            group: Some("g".to_owned()),
            local: true,
            active: true,
            implicit: Implicit::AuthAdminKeep,
            ..plain("a.b")
        }]
    );
    assert_eq!(
        translated(&when("action.id.indexOf(\"a.b.\") === 0", "NO")),
        [Translated {
            prefix: true,
            implicit: Implicit::No,
            ..plain("a.b.")
        }]
    );
    for (result, implicit) in [
        ("YES", Implicit::Yes),
        ("NO", Implicit::No),
        ("AUTH_SELF", Implicit::AuthSelf),
        ("AUTH_SELF_KEEP", Implicit::AuthSelfKeep),
        ("AUTH_ADMIN", Implicit::AuthAdmin),
        ("AUTH_ADMIN_KEEP", Implicit::AuthAdminKeep),
    ] {
        let unbraced = rule(&format!(
            "if (action.id == \"a.b\") return polkit.Result.{result};"
        ));
        assert_eq!(
            translated(&unbraced),
            [Translated {
                implicit,
                ..plain("a.b")
            }]
        );
    }
    assert_eq!(translated(&when("action.id == \"a.b\"", "NOT_HANDLED")), []);
    // Its own names for the action and the subject; comments of both kinds.
    let named = "// a line\n/* a block\n */ polkit.addRule(function(a, s) { if (a.id == \"x.y\" \
                 && s.local) { return polkit.Result.YES; } });";
    assert_eq!(
        translated(named),
        [Translated {
            local: true,
            ..plain("x.y")
        }]
    );
    assert_eq!(translated(""), []);
}

/// A condition is spread into its conjunctions: `(a || b) && (c || d)` is
/// four rules, in order.
#[test]
fn a_condition_is_spread_into_its_conjunctions_in_order() {
    let rules = translated(&when(
        "(action.id == \"a.one\" || action.id == \"a.two\") && (subject.user == \"u\" || \
         subject.isInGroup(\"g\"))",
        "YES",
    ));
    let spread: Vec<(&str, Option<&str>, Option<&str>)> = rules
        .iter()
        .map(|rule| {
            (
                rule.action.as_str(),
                rule.user.as_deref(),
                rule.group.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        spread,
        [
            ("a.one", Some("u"), None),
            ("a.one", None, Some("g")),
            ("a.two", Some("u"), None),
            ("a.two", None, Some("g")),
        ]
    );
}

/// Verifies: REQ-SEC-8. Whatever is no declarative form refuses the file,
/// saying what and where. Technique: one breaker per rule. Oracle: the
/// forms this reader takes, and polkit's `addAdminRule`, which would name
/// administrators to the authority (D-20261231-0133).
#[test]
fn whatever_is_no_declarative_form_refuses_the_file_where_it_stands() {
    let cases = [
        (
            "polkit.addAdminRule(function(action, subject) { return [\"unix-group:sudo\"]; });"
                .to_owned(),
            "`addAdminRule` at byte 7, where a declarative form has addRule",
        ),
        (
            when("subject.user !== \"x\"", "YES"),
            "byte 60 holds a character no declarative form uses",
        ),
        (
            when("action.id == \"a\\\"b\"", "YES"),
            "a string at byte 60 has an escape or does not end",
        ),
        ("/* open".to_owned(), "a comment at byte 0 does not end"),
        (
            when("action.id == \"a.b\"", "MAYBE"),
            "polkit.Result.MAYBE is none of polkit's results",
        ),
        (
            when("subject.isInGroup(\"g\")", "YES"),
            "a condition does not name exactly one action, or names two users or two groups",
        ),
        (
            when("action.id == \"a.b\" && action.id == \"a.c\"", "YES"),
            "a condition does not name exactly one action, or names two users or two groups",
        ),
        (
            when(
                "action.id == \"a.b\" && subject.user == \"u\" && subject.user == \"v\"",
                "YES",
            ),
            "a condition does not name exactly one action, or names two users or two groups",
        ),
        (
            when(
                "action.id == \"a.b\" && subject.isInGroup(\"g\") && subject.isInGroup(\"h\")",
                "YES",
            ),
            "a condition does not name exactly one action, or names two users or two groups",
        ),
        (
            when("action.id == \"a..b\"", "YES"),
            "\"a..b\" is no action's identifier, nor the beginning of one",
        ),
        (
            when("action.id.indexOf(\"a.b\") == 0", "YES"),
            "\"a.b\" is no action's identifier, nor the beginning of one",
        ),
        (
            when("action.id.indexOf(\"a.\") == 1", "YES"),
            "byte 74 holds a character no declarative form uses",
        ),
        (
            when("other.id == \"a.b\"", "YES"),
            "`other` at byte 47, where a declarative form has an action's id or a subject's \
             user, isInGroup, local or active",
        ),
        (
            when("subject.local == false", "YES"),
            "`false` at byte 64, where a declarative form has true",
        ),
        (
            when("action.id = \"a.b\"", "YES"),
            "byte 57 holds a character no declarative form uses",
        ),
        (
            when("action.id < \"a.b\"", "YES"),
            "byte 57 holds a character no declarative form uses",
        ),
        (
            rule("var x = 1;"),
            "`var` at byte 43, where a declarative form has if",
        ),
        (
            "polkit.addRule(function(action, subject) {".to_owned(),
            "the end at byte 42, where a declarative form has if",
        ),
        (
            when("action.id == x", "YES"),
            "`x` at byte 60, where a declarative form has a string",
        ),
        (
            when("action.id == \"a.b\" subject.local", "YES"),
            "`subject` at byte 66, where a declarative form has )",
        ),
        (
            when("action.id 1", "YES"),
            "byte 57 holds a character no declarative form uses",
        ),
        (
            when("(action.id == \"a.b\"", "YES"),
            "`{` at byte 68, where a declarative form has )",
        ),
        (
            "polkit.addRule(function(1".to_owned(),
            "byte 24 holds a character no declarative form uses",
        ),
        (
            when("action.id == \"a.b\" \"x\"", "YES"),
            "\"x\" at byte 66, where a declarative form has )",
        ),
        (
            when("action.id == \"a.b\" 0", "YES"),
            "`0` at byte 66, where a declarative form has )",
        ),
        // `/*/` opens a comment and ends none.
        ("/*/ open".to_owned(), "a comment at byte 0 does not end"),
        // polkit leaves the function at a `NOT_HANDLED`: the statements
        // after it would answer what polkit never lets them.
        (
            rule(
                "if (action.id == \"a.b\") return polkit.Result.NOT_HANDLED; \
                 if (action.id == \"a.c\") return polkit.Result.YES;",
            ),
            "polkit.Result.NOT_HANDLED at byte 88 is not its function's last statement",
        ),
    ];
    for (text, expected) in &cases {
        assert_eq!(refused(text), *expected, "{text}");
    }
    assert_eq!(
        refused("\u{ff}"),
        "byte 0 holds a character no declarative form uses"
    );
    assert_eq!(read(&[0xff]), Err(Error::Encoding));
    assert_eq!(read(&vec![b' '; LONGEST + 1]), Err(Error::Long));
}

/// A condition that spreads into more than [`MOST`] rules refuses the file
/// rather than grow without bound.
#[test]
fn a_condition_spreading_beyond_its_bound_is_refused() {
    let wide = |count: usize, prefix: &str| {
        (0..count)
            .map(|index| format!("{prefix} == \"a{index}\""))
            .collect::<Vec<_>>()
            .join(" || ")
    };
    // Nine actions times nine users times nine groups: 729 conjunctions.
    let condition = format!(
        "({}) && ({}) && ({})",
        wide(9, "action.id"),
        wide(9, "subject.user"),
        (0..9)
            .map(|index| format!("subject.isInGroup(\"g{index}\")"))
            .collect::<Vec<_>>()
            .join(" || ")
    );
    assert_eq!(read(when(&condition, "YES").as_bytes()), Err(Error::Many));
    let many = wide(MOST + 1, "action.id");
    assert_eq!(read(when(&many, "YES").as_bytes()), Err(Error::Many));
    let rules = (0..=MOST)
        .map(|index| format!("if (action.id == \"a.n{index}\") return polkit.Result.YES;"))
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(read(rule(&rules).as_bytes()), Err(Error::Many));
    assert_eq!(
        Error::Many.to_string(),
        "its conditions make more than the 256 rules a file may"
    );
    assert_eq!(
        Error::Long.to_string(),
        "it is longer than the 65536 bytes a rules file may be"
    );
    assert_eq!(Error::Encoding.to_string(), "it is no UTF-8");
}

/// Verifies: REQ-SEC-8. Parentheses nest at most [`DEEPEST`] deep, so
/// that a file cannot run the reader out of its stack. Technique: boundary
/// value analysis, at the bound and one past it.
#[test]
fn parentheses_nest_to_their_bound_and_no_deeper() {
    let nested = |depth: usize| {
        format!(
            "{}action.id == \"a.b\"{}",
            "(".repeat(depth),
            ")".repeat(depth)
        )
    };
    assert_eq!(translated(&when(&nested(DEEPEST), "YES")), [plain("a.b")]);
    assert_eq!(
        read(when(&nested(DEEPEST + 1), "YES").as_bytes()),
        Err(Error::Deep(79))
    );
    assert_eq!(
        Error::Deep(79).to_string(),
        "parentheses at byte 79 nest deeper than the 32 a condition may"
    );
    let comment = format!("/*/ */ {}", when("action.id == \"a.b\"", "YES"));
    assert_eq!(translated(&comment), [plain("a.b")]);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Any bytes are translated or refused, never a panic, and what is
    /// translated names an action or a beginning that is one.
    #[test]
    fn any_bytes_are_translated_or_refused(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
        if let Ok(rules) = read(&bytes) {
            for rule in rules {
                prop_assert!(!rule.action.is_empty());
            }
        }
    }
}
