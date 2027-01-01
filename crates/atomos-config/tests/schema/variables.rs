// SPDX-License-Identifier: Apache-2.0

//! The variables, read before the rest of the file (decision 0282, T1, T4):
//! a list of entries, each a name and one source.

use atomos_config::error::Error;
use indoc::indoc;

use crate::common::projects::{FILE, alone};
use crate::common::refusals::expect_invalid;

/// The variables of `source`, as the build reads them before it resolves
/// them.
fn declared(
    source: &str,
) -> Result<Vec<atomos_yaml::Spanned<atomos_config::schema::variables::Variable>>, Error> {
    atomos_config::schema::variables::declared(FILE, source)
}

/// Verifies: S-SUBST-1, S-FILE-5.
#[test]
fn the_variables_are_read_out_of_a_file_whose_values_are_not_yet_put_in() {
    // Requirement T1/T4; technique: partition (each source, a limit's three
    // forms); oracle: the declaration as written. The rest of the file holds
    // `${name}` where a list goes, which reads only once the values are in.
    use atomos_config::schema::variables::{Datum, From};

    let source = indoc! {"
        variables:
          - name: release
            value: 2.4.1
          # a comment between entries is a comment

          - name: revision
            command: [/usr/bin/git, rev-parse, --short, HEAD]
            working_directory: ../source
          - name: slow
            command: [/usr/bin/make, version]
            timeout: 10min
          - name: patient
            command: [/usr/bin/make, version]
            timeout: unlimited
          - name: notes
            file: NOTES

        description: ${release}
        packages: ${notes}
    "};
    let variables = declared(source).expect("the variables read on their own");
    let named = |name: &str| {
        variables
            .iter()
            .find(|variable| variable.value.name.value == name)
            .and_then(|variable| variable.value.from())
    };
    assert_eq!(variables.len(), 5);
    assert_eq!(named("notes"), Some(From::File("NOTES".to_owned())));
    assert_eq!(
        named("release"),
        Some(From::Literal(Datum::Text("2.4.1".to_owned())))
    );
    assert_eq!(
        named("revision"),
        Some(From::Command {
            argv: vec![
                "/usr/bin/git".to_owned(),
                "rev-parse".to_owned(),
                "--short".to_owned(),
                "HEAD".to_owned(),
            ],
            working_directory: Some("../source".to_owned()),
            seconds: Some(60),
        }),
        "a minute when the variable says nothing"
    );
    let seconds = |name: &str| match named(name) {
        Some(From::Command { seconds, .. }) => seconds,
        other => panic!("{other:?}"),
    };
    assert_eq!(seconds("slow"), Some(600));
    assert_eq!(
        seconds("patient"),
        None,
        "`unlimited` is no limit, said on purpose"
    );
    // Written in the order of the file, which is the order they are filled.
    let order: Vec<&str> = variables
        .iter()
        .map(|variable| variable.value.name.value.as_str())
        .collect();
    assert_eq!(order, ["release", "revision", "slow", "patient", "notes"]);

    // And a file with no variables is not an error; it has none.
    assert!(
        declared("packages: [vim]\n")
            .expect("no variables is fine")
            .is_empty()
    );
}

#[test]
fn a_file_with_a_carriage_return_is_refused_before_any_variable_is_filled() {
    // Requirement T1: the file is read as YAML, whole, before a command
    // runs. Technique: error guessing; oracle: the reader's refusal at its
    // line.
    let source = "description: something\r\nvariables:\r\n  - name: revision\r\n    command: \
                  [/usr/bin/git, rev-parse]\r\n";
    let said = declared(source).expect_err("a carriage return").to_string();
    assert!(said.contains("gw.atomos.yaml:1"), "{said}");
    assert!(said.contains("a carriage return"), "{said}");
}

#[test]
fn a_mistake_in_a_variable_is_reported_against_its_line_in_the_file() {
    let source = indoc! {"
        description: something

        variables:
          - name: revision
            command: [git, rev-parse]
    "};
    let said = declared(source)
        .expect_err("git is not an absolute path")
        .to_string();
    assert!(said.contains("gw.atomos.yaml:5"), "{said}");
    assert!(said.contains("PATH"), "and why: {said}");
}

#[test]
fn a_variable_is_named_as_every_name_is() {
    // Requirement T2 (the rulebook's names); technique: partition and
    // boundary (63 and 64 characters); oracle: rules.md "Names".
    let named = |name: &str| declared(&format!("variables:\n  - name: {name}\n    value: x\n"));
    for refused in ["Release", "1st", "_x", "a_b", "a.b", "a-", &"a".repeat(64)] {
        let error = named(refused).expect_err(refused);
        let said = atomos_error::said(&error);
        assert!(said.contains("not a name"), "{refused}: {said}");
        assert!(said.contains("variables.name"), "{refused}: {said}");
    }
    for name in ["release", "r2", "a-b", &"a".repeat(63)] {
        named(name).unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
    }
}

/// Verifies: C-HOME-2.
#[test]
fn a_name_two_variables_of_a_file_have_is_refused_naming_the_first() {
    // Requirement T4 (no shadowing); technique: state (a second entry of a
    // name); oracle: the first's line in the message.
    let Error::Invalid(error) =
        declared("variables:\n  - name: a\n    value: one\n  - name: a\n    value: two\n")
            .expect_err("one name, one value")
    else {
        panic!("a refusal of a field");
    };
    assert_eq!(error.field, "variables.name");
    assert_eq!(error.location.line, 4);
    assert!(error.found.contains("line 2"), "{}", error.found);
}

/// Verifies: S-SUBST-4.
#[test]
fn a_variable_needs_exactly_one_source() {
    // Requirement S3; technique: partition (none, two); oracle: the rule.
    for (body, expected) in [
        (
            "variables:\n  - name: a\n    value: one\n    file: two\n",
            "more than one",
        ),
        ("variables:\n  - name: a\n", "nothing to fill it"),
    ] {
        let error = expect_invalid(body);
        assert_eq!(error.field, "variables");
        assert!(error.problem.contains(expected), "{}", error.problem);
    }
}

#[test]
fn a_variable_without_a_name_is_refused() {
    let said = atomos_error::said(&declared("variables:\n  - value: one\n").expect_err("no name"));
    assert!(said.contains("name"), "{said}");
}

#[test]
fn a_working_directory_without_a_command_is_refused() {
    // Two fields that describe one thing, and one of them alone is a
    // misunderstanding worth naming: a file path is relative to the
    // configuration, so a directory to run in means nothing beside it.
    let error =
        expect_invalid("variables:\n  - name: a\n    file: VERSION\n    working_directory: src\n");
    assert_eq!(error.field, "variables.working_directory");
    assert_eq!(error.location.line, 4);
    assert!(
        error.remedy.contains("relative to the configuration"),
        "{}",
        error.remedy
    );
}

/// Verifies: REQ-RESOURCE-84.
#[test]
fn a_file_of_the_build_machine_is_refused_and_the_refusal_says_both_ways() {
    // D-20261224-1424-2 and R68-10: a variable's file is the project's;
    // technique: partition of `file:` (absolute, climbing out by `..`,
    // empty; a relative path and one with `./` the boundary that passes);
    // oracle: the refusal at `file`, naming the project and the vault.
    for (written, problem) in [
        (
            "/etc/hostname",
            "a source on the build machine, outside the project",
        ),
        (
            "../VERSION",
            "the source climbs out of the configuration's directory",
        ),
        (
            "versions/../../VERSION",
            "the source climbs out of the configuration's directory",
        ),
        ("\"\"", "no source path"),
    ] {
        let error = expect_invalid(&format!("variables:\n  - name: a\n    file: {written}\n"));
        assert_eq!(error.field, "variables.file", "{written}");
        assert_eq!(error.problem, problem, "{written}");
        assert_eq!(
            (error.location.line, error.location.column),
            (3, 11),
            "{written}"
        );
        assert!(
            error.remedy.contains("put the file into the project")
                && error.remedy.contains("it belongs in the vault"),
            "{}",
            error.remedy
        );
    }
    for written in ["VERSION", "./VERSION", "versions/VERSION"] {
        atomos_config::schema::variables::declared(
            FILE,
            &format!("variables:\n  - name: a\n    file: {written}\n"),
        )
        .unwrap_or_else(|error| panic!("{written}: {}", atomos_error::said(&error)));
    }
}

#[test]
fn a_time_limit_without_a_command_is_refused() {
    // Only a command can take long; a file is read and a value is written.
    let error = expect_invalid("variables:\n  - name: a\n    file: VERSION\n    timeout: 30s\n");
    assert_eq!(error.field, "variables.timeout");
    assert!(
        error.expected.contains("beside `command`"),
        "{}",
        atomos_error::said(&error)
    );
}

/// Verifies: S-SUBST-3.
#[test]
fn a_variable_that_refers_to_another_variable_is_refused_at_its_opening() {
    // Requirement T3 (one pass); technique: partition (in a value, in a
    // command's word, in a list inside a value); oracle: the `${`'s line
    // and column.
    for (source, line, column) in [
        (
            "variables:\n  - name: a\n    value: one\n  - name: b\n    value: \"x${a}\"\n",
            5,
            14,
        ),
        (
            "variables:\n  - name: b\n    command: [/usr/bin/echo, \"${a}\"]\n",
            3,
            31,
        ),
        ("variables:\n  - name: b\n    value: [x, \"${a}\"]\n", 3, 17),
    ] {
        let Error::Invalid(error) = declared(source).expect_err("one pass, no recursion") else {
            panic!("a refusal of a field");
        };
        assert!(
            error.problem.contains("refers to another variable"),
            "{}",
            error.problem
        );
        assert!(error.remedy.contains("resolved once"), "{}", error.remedy);
        assert_eq!(error.found, "`${a}`");
        assert_eq!(
            (error.location.line, error.location.column),
            (line, column),
            "{source}"
        );
    }
}

#[test]
fn an_opening_that_begins_no_variable_is_refused_in_the_list_too() {
    // Requirement T2's grammar, the same in the list as anywhere: a `${`
    // with no name and `}` after it is refused where it is. Technique:
    // error guessing (an opening left open); oracle: the refusal at the
    // `${`'s line and column.
    let Error::Invalid(error) = declared("variables:\n  - name: a\n    value: \"x ${\"\n")
        .expect_err("an opening left open")
    else {
        panic!("a refusal of a field");
    };
    assert_eq!(error.problem, "a `${` that begins no variable");
    assert_eq!((error.location.line, error.location.column), (3, 15));
}

#[test]
fn a_comment_that_mentions_a_variable_is_no_reference() {
    // A comment is no value: what it says is never read.
    let variables = declared(
        "variables:\n  # ${a} is the release\n  - name: a\n    value: one\n\
         # use ${a} below\npackages: [vim]\n",
    )
    .expect("comments are not variables");
    assert_eq!(variables.len(), 1);
}

#[test]
fn the_characters_of_an_opening_are_written_twice_dollared_in_a_variable_too() {
    // Requirement T2's escape, the same in the list as anywhere: `$${` is
    // the characters `${`.
    use atomos_config::schema::variables::{Datum, From};

    let variables = declared("variables:\n  - name: a\n    value: \"$${HOME} and $$x\"\n")
        .expect("an escape is no reference");
    assert_eq!(
        variables[0].value.from(),
        Some(From::Literal(Datum::Text("${HOME} and $$x".to_owned())))
    );
}

#[test]
fn a_value_no_variable_can_hold_is_said_in_the_files_terms() {
    // The parser's own words named a type of this crate and an option of its
    // own, which nobody writing the file can look up.
    use atomos_config::schema::variables::{Datum, From};

    for (value, said) in [
        ("[1, ~]", "a null"),
        ("{a: }", "a null"),
        // One past the largest whole number, written as one and as a decimal,
        // and past what 64 bits hold either way: each would be rounded, and
        // stand for another number.
        ("9223372036854775808", "in quotes it is text"),
        ("-1e19", "in quotes it is text"),
        ("18446744073709551616", "in quotes it is text"),
        ("-9223372036854775809", "in quotes it is text"),
        // A decimal past every one is no number at all.
        (
            "1e999",
            "expected a number here, and found a number past those bounds",
        ),
    ] {
        let source = format!("variables:\n  - name: v\n    value: {value}\n");
        let error = declared(&source).expect_err("no value a variable can hold");
        let message = error.to_string();
        assert!(message.contains(said), "for {value}: {message}");
        assert!(
            !message.contains("Datum") && !message.contains("reject_"),
            "for {value}: {message}"
        );
    }

    // What another reader of YAML takes for a number that is no finite one
    // is refused where a value of any kind goes, to be quoted (Q-525); in
    // quotes, it is the text it says.
    let said = atomos_error::said(
        &declared("variables:\n  - name: v\n    value: .nan\n").expect_err("typed"),
    );
    assert!(
        said.contains(
            "`.nan` is text to atomos, but YAML 1.1 and 1.2 read it as a number: where a value \
             of any kind goes, write it in quotes -- \".nan\""
        ),
        "{said}"
    );
    let nan = declared("variables:\n  - name: v\n    value: '.nan'\n").expect("text");
    assert_eq!(
        nan[0].value.from(),
        Some(From::Literal(Datum::Text(".nan".to_owned())))
    );

    // Something YAML does not make, offered by another reader: refused, with
    // what a value may be instead.
    let bytes = serde::de::value::BytesDeserializer::<serde::de::value::Error>::new(b"\x00");
    let error = <Datum as serde::Deserialize>::deserialize(bytes).expect_err("bytes are no value");
    assert!(
        error.to_string().contains("text, a number, true or false"),
        "{}",
        atomos_error::said(&error)
    );

    // And the largest there is, either way, is held as it was written.
    for (value, held) in [
        ("9223372036854775807", Datum::Number(i64::MAX)),
        ("-9223372036854775808", Datum::Number(i64::MIN)),
    ] {
        let source = format!("variables:\n  - name: v\n    value: {value}\n");
        let variables = declared(&source).expect("a number a variable holds");
        assert_eq!(variables[0].value.from(), Some(From::Literal(held)));
    }
}

#[test]
fn an_empty_command_is_refused() {
    let error = expect_invalid("variables:\n  - name: a\n    command: []\n");
    assert_eq!(error.field, "variables.command");
    assert!(error.remedy.contains("absolute path"), "{}", error.remedy);
}

#[test]
fn a_message_about_a_variable_points_into_it_even_when_it_has_nothing() {
    // With no field to point at -- a variable with only its name, one with
    // only `parse`, an empty command -- the message points at the variable's
    // entry, never at the top of the file.
    for (list, line) in [
        ("variables:\n  - name: a\n", 2),
        ("variables:\n  - name: a\n    parse: yaml\n", 2),
        ("variables:\n  - name: a\n    command: []\n", 2),
    ] {
        let Error::Invalid(through_the_list) = declared(list).expect_err("refused") else {
            panic!("a variable on its own terms");
        };
        let Error::Invalid(through_the_file) = alone(list).expect_err("refused") else {
            panic!("a variable on its own terms");
        };
        for error in [through_the_list, through_the_file] {
            assert_eq!(
                error.location.line,
                line,
                "{list}: {}",
                atomos_error::said(&error)
            );
        }
    }
}

#[test]
fn yaml_the_list_itself_cannot_hold_is_reported_at_its_place() {
    let said = declared("variables:\n  - name: a\n    value: [one, two\n")
        .expect_err("an unclosed list")
        .to_string();
    assert!(said.starts_with("gw.atomos.yaml:3:"), "{said}");
}

#[test]
fn a_value_may_be_anything_yaml_can_hold() {
    // Simple values, lists, tables, and tables inside lists. The order a
    // scalar is read in is YAML's own: a truth, then a number, then a
    // decimal, then text -- so `2.4.1` is text because it is none of the
    // others.
    use std::collections::BTreeMap;

    use atomos_config::schema::variables::{Datum, From};

    let variables = declared(indoc! {"
        variables:
          - name: enabled
            value: true
          - name: workers
            value: 8
          - name: ratio
            value: 1.5
          - name: release
            value: 2.4.1
          - name: admins
            value:
              - { name: ada, shell: /bin/bash }
              - { name: grace }
    "})
    .expect("every kind of value reads");

    let literal = |name: &str| match variables
        .iter()
        .find(|variable| variable.value.name.value == name)
        .and_then(|variable| variable.value.from())
    {
        Some(From::Literal(datum)) => datum,
        other => panic!("{name} is {other:?}"),
    };
    assert_eq!(literal("enabled"), Datum::Truth(true));
    assert_eq!(literal("workers"), Datum::Number(8));
    assert_eq!(literal("ratio"), Datum::Decimal(1.5));
    assert_eq!(literal("release"), Datum::Text("2.4.1".to_owned()));
    assert_eq!(
        literal("admins"),
        Datum::List(vec![
            Datum::Table(BTreeMap::from([
                ("name".to_owned(), Datum::Text("ada".to_owned())),
                ("shell".to_owned(), Datum::Text("/bin/bash".to_owned())),
            ])),
            Datum::Table(BTreeMap::from([(
                "name".to_owned(),
                Datum::Text("grace".to_owned())
            )])),
        ])
    );
}

#[test]
fn a_template_s_statement_in_a_variable_is_text() {
    // Requirement T3 and Q-270: the YAML holds no template language, so a
    // statement is the characters it is.
    use atomos_config::schema::variables::{Datum, From};

    let variables =
        declared("variables:\n  - name: a\n    value: \"{% if true %}{{ x }}\"\n").expect("text");
    assert_eq!(
        variables[0].value.from(),
        Some(From::Literal(Datum::Text(
            "{% if true %}{{ x }}".to_owned()
        )))
    );
}

#[test]
fn only_output_is_parsed_and_only_as_yaml() {
    // A written value is already YAML; parsing it again is a misunderstanding
    // worth naming. And the format list is closed: a format nothing reads is a
    // refusal here rather than a surprise at a build.
    let error = expect_invalid("variables:\n  - name: a\n    value: { x: 1 }\n    parse: yaml\n");
    assert_eq!(error.field, "variables.parse");

    assert!(
        alone("variables:\n  - name: a\n    file: x.json\n    parse: json\n").is_err(),
        "json is read as yaml, and has no key of its own"
    );
}

#[test]
fn a_command_s_structured_output_is_read_by_the_configuration_s_own_rules() {
    // YAML 1.2's yes and no (Q-521): a command that prints `yes` never
    // gives `true`, the consent nobody wrote. Nor its text: a value of any
    // kind, it is refused, YAML 1.1 reading a truth value there (Q-525);
    // printed in quotes, it is the text.
    use atomos_config::schema::variables::{Datum, structured};
    for printed in ["yes", "on", "y", "no", "off"] {
        let refused = structured(printed).expect_err("typed by YAML 1.1");
        assert!(
            atomos_error::said(&refused).contains(&format!(
                "`{printed}` is text to atomos, but YAML 1.1 reads it as a truth value"
            )),
            "{printed}: {refused:?}"
        );
        let read = structured(&format!("'{printed}'")).expect("quoted text");
        assert!(
            matches!(&read, Datum::Text(text) if text == printed),
            "{printed}: {read:?}"
        );
    }
    assert!(matches!(structured("true"), Ok(Datum::Truth(true))));
    assert!(matches!(structured("false"), Ok(Datum::Truth(false))));
}

#[test]
fn text_a_command_gives_is_a_number_only_where_written_as_one_prints() {
    // A value's kind is what it is, canonically; technique:
    // partition and boundary; oracle: Rust's own printing of the number.
    use atomos_config::schema::variables::{Datum, detected};
    for (printed, read) in [
        ("8\n", Datum::Number(8)),
        ("-3", Datum::Number(-3)),
        ("2.5\r\n", Datum::Decimal(2.5)),
        ("0123", Datum::Text("0123".to_owned())),
        ("+4", Datum::Text("+4".to_owned())),
        ("1.50", Datum::Text("1.50".to_owned())),
        ("2.4.1\n\n", Datum::Text("2.4.1".to_owned())),
        (
            "9223372036854775808",
            Datum::Text("9223372036854775808".to_owned()),
        ),
        ("inf.0", Datum::Text("inf.0".to_owned())),
        ("  8", Datum::Text("  8".to_owned())),
    ] {
        assert_eq!(detected(printed), read, "{printed:?}");
    }
}
