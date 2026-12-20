// SPDX-License-Identifier: Apache-2.0

//! The variables block, read before the file can be rendered.

use atomos_config::error::Error;
use indoc::indoc;

use crate::common::projects::{FILE, alone};
use crate::common::refusals::expect_invalid;

#[test]
fn the_variables_block_is_read_out_of_a_file_that_is_not_yet_renderable() {
    use atomos_config::schema::variables::{Datum, From, block_of};

    // The point of reading the block on its own: the rest of the file is still
    // full of tags and is not YAML anybody can parse.
    let source = indoc! {"
        variables:
          release:
            value: 2.4.1
          # a comment does not end a block, and neither does a blank line

          revision:
            command: [/usr/bin/git, rev-parse, --short, HEAD]
            working_directory: ../source
          slow:
            command: [/usr/bin/make, version]
            timeout: 10min
          patient:
            command: [/usr/bin/make, version]
            timeout: unlimited
          notes:
            file: NOTES

        description: {{ release }}
        packages: [{{ release }}]
    "};
    let variables = block_of(FILE, source).expect("the block parses on its own");
    assert_eq!(variables.len(), 5);
    assert_eq!(
        variables["notes"].value.from(),
        Some(From::File("NOTES".to_owned()))
    );
    assert_eq!(
        variables["release"].value.from(),
        Some(From::Literal(Datum::Text("2.4.1".to_owned())))
    );
    assert_eq!(
        variables["revision"].value.from(),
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
    let seconds = |name: &str| match variables[name].value.from() {
        Some(From::Command { seconds, .. }) => seconds,
        other => panic!("{other:?}"),
    };
    assert_eq!(seconds("slow"), Some(600));
    assert_eq!(
        seconds("patient"),
        None,
        "`unlimited` is no limit, said on purpose"
    );

    // And a file with no block at all is not an error; it has no variables.
    assert!(
        block_of(FILE, "packages: [vim]\n")
            .expect("no block is fine")
            .is_empty()
    );
}

#[test]
fn a_block_with_a_carriage_return_is_refused_as_the_whole_file_is() {
    use atomos_config::schema::variables::block_of;

    // Sliced by `lines`, the carriage returns before each line feed were
    // taken for part of the line's end: the block read, and its command was
    // run, before the whole file was refused for them.
    let source = "description: something\r\nvariables:\r\n  revision:\r\n    command: \
                  [/usr/bin/git, rev-parse]\r\n";
    let error = block_of(FILE, source).expect_err("a carriage return");
    let said = error.to_string();
    assert!(said.contains("gw.atomos.yaml:2"), "{said}");
    assert!(said.contains("a carriage return"), "{said}");
}

#[test]
fn a_mistake_in_the_block_is_reported_against_the_line_in_the_file() {
    use atomos_config::schema::variables::block_of;

    // The block is parsed out of the middle of a file, so its own line numbers
    // are useless unless they are the file's. They are.
    let source = indoc! {"
        description: something

        variables:
          revision:
            command: [git, rev-parse]
    "};
    let error = block_of(FILE, source).expect_err("git is not an absolute path");
    let said = error.to_string();
    assert!(said.contains("gw.atomos.yaml:5"), "{said}");
    assert!(said.contains("PATH"), "and why: {said}");
}

#[test]
fn a_variable_is_named_as_a_template_tag_can_hold_it() {
    use atomos_config::schema::variables::block_of;
    let named = |name: &str| block_of(FILE, &format!("variables:\n  {name}:\n    value: x\n"));
    for refused in ["Release", "1st", "_x", "a-b", "a.b", &"a".repeat(65)] {
        let error = named(refused).expect_err(refused);
        assert!(
            error
                .to_string()
                .contains("not a name a template tag can hold"),
            "{refused}: {}",
            atomos_journal::said(&error)
        );
    }
    for name in ["release", "r2", "a_b", &"a".repeat(64)] {
        named(name).unwrap_or_else(|error| panic!("{name}: {}", atomos_journal::said(&error)));
    }
}

#[test]
fn a_variable_needs_exactly_one_source() {
    for (body, expected) in [
        (
            "variables:\n  a:\n    value: one\n    file: two\n",
            "more than one",
        ),
        ("variables:\n  a: {}\n", "nothing to fill it"),
    ] {
        let error = expect_invalid(body);
        assert!(error.field.starts_with("variables"), "{}", error.field);
        assert!(error.problem.contains(expected), "{}", error.problem);
    }
}

#[test]
fn a_working_directory_without_a_command_is_refused() {
    // Two fields that describe one thing, and one of them alone is a
    // misunderstanding worth naming: a file path is relative to the
    // configuration, so a directory to run in means nothing beside it.
    let error = expect_invalid("variables:\n  a:\n    file: VERSION\n    working_directory: src\n");
    assert_eq!(error.field, "variables.a.working_directory");
    assert!(
        error.remedy.contains("relative to the configuration"),
        "{}",
        error.remedy
    );
}

#[test]
fn a_time_limit_without_a_command_is_refused() {
    // Only a command can take long; a file is read and a value is written.
    let error = expect_invalid("variables:\n  a:\n    file: VERSION\n    timeout: 30s\n");
    assert_eq!(error.field, "variables.a.timeout");
    assert!(
        error.expected.contains("beside `command`"),
        "{}",
        atomos_journal::said(&error)
    );
}

#[test]
fn a_variable_that_refers_to_another_variable_is_refused_with_the_reason() {
    use atomos_config::schema::variables::block_of;

    let error = block_of(
        FILE,
        "variables:\n  a:\n    value: one\n  b:\n    value: \"{{ a }}\"\n",
    )
    .expect_err("one pass, no recursion");
    let said = error.to_string();
    assert!(said.contains("refers to another variable"), "{said}");
    assert!(said.contains("resolved once"), "{said}");
    assert!(
        said.contains("gw.atomos.yaml:5:1:"),
        "at the line with the tag: {said}"
    );
}

#[test]
fn a_comment_that_mentions_a_tag_is_not_a_variable() {
    // The block runs on through the comments after it, and a comment saying
    // where a variable is used is the most natural one to write there.
    use atomos_config::schema::variables::block_of;

    let variables = block_of(
        FILE,
        "variables:\n  # {{ a }} is the release\n  a:\n    value: one\n\
         # use {{ a }} below\npackages: [vim]\n",
    )
    .expect("comments are not variables");
    assert_eq!(variables.len(), 1);
}

#[test]
fn a_value_no_variable_can_hold_is_said_in_the_files_terms() {
    // The parser's own words named a type of this crate and an option of its
    // own, which nobody writing the file can look up.
    use atomos_config::schema::variables::{Datum, From, block_of};

    for (value, said) in [
        ("[1, ~]", "a null"),
        ("{a: }", "a null"),
        // One past the largest whole number, written as one and as a decimal,
        // and past what 64 bits hold either way: each would be rounded, and
        // print as another number.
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
        let source = format!("variables:\n  v:\n    value: {value}\n");
        let error = block_of(FILE, &source).expect_err("no value a variable can hold");
        let message = error.to_string();
        assert!(message.contains(said), "for {value}: {message}");
        assert!(
            !message.contains("Datum") && !message.contains("reject_"),
            "for {value}: {message}"
        );
    }

    // What another reader of YAML takes for a number that is no finite one
    // is refused where a value of any kind goes, to be quoted (Q-525); in
    // quotes, it is the text it says, and printed as written.
    let said = atomos_journal::said(
        &block_of(FILE, "variables:\n  v:\n    value: .nan\n").expect_err("typed"),
    );
    assert!(
        said.contains(
            "`.nan` is text to atomos, but YAML 1.1 and 1.2 read it as a number: where a value \
             of any kind goes, write it in quotes -- \".nan\""
        ),
        "{said}"
    );
    let nan = block_of(FILE, "variables:\n  v:\n    value: '.nan'\n").expect("text");
    assert!(format!("{nan:?}").contains("Text(\".nan\")"), "{nan:?}");

    // Something YAML does not make, offered by another reader: refused, with
    // what a value may be instead.
    let bytes = serde::de::value::BytesDeserializer::<serde::de::value::Error>::new(b"\x00");
    let error = <Datum as serde::Deserialize>::deserialize(bytes).expect_err("bytes are no value");
    assert!(
        error.to_string().contains("text, a number, true or false"),
        "{}",
        atomos_journal::said(&error)
    );

    // And the largest there is, either way, is held as it was written.
    for (value, held) in [
        ("9223372036854775807", Datum::Number(i64::MAX)),
        ("-9223372036854775808", Datum::Number(i64::MIN)),
    ] {
        let source = format!("variables:\n  v:\n    value: {value}\n");
        let variables = block_of(FILE, &source).expect("a number a variable holds");
        assert_eq!(variables["v"].value.from(), Some(From::Literal(held)));
    }
}

#[test]
fn a_name_a_template_tag_could_not_hold_is_refused() {
    let error = expect_invalid("variables:\n  Release Tag:\n    value: one\n");
    assert_eq!(error.field, "variables");
    assert!(error.found.contains("Release Tag"), "{}", error.found);
}

#[test]
fn an_empty_command_is_refused() {
    let error = expect_invalid("variables:\n  a:\n    command: []\n");
    assert_eq!(error.field, "variables.a.command");
    assert!(error.remedy.contains("absolute path"), "{}", error.remedy);
}

#[test]
fn a_message_about_a_variable_points_into_it_even_when_it_has_nothing() {
    // A map key has no span of its own: with no field to point at -- an empty
    // variable, one with only `parse`, an empty command -- the message points
    // at the variable's own block, never at the top of the file.
    use atomos_config::schema::variables::block_of;

    for (block, line) in [
        ("variables:\n  a: {}\n", 2),
        ("variables:\n  a:\n    parse: yaml\n", 3),
        ("variables:\n  a:\n    command: []\n", 3),
    ] {
        let Error::Invalid(through_the_block) = block_of(FILE, block).expect_err("refused") else {
            panic!("a variable on its own terms");
        };
        let Error::Invalid(through_the_file) = alone(block).expect_err("refused") else {
            panic!("a variable on its own terms");
        };
        for error in [through_the_block, through_the_file] {
            assert_eq!(
                error.location.line,
                line,
                "{block}: {}",
                atomos_journal::said(&error)
            );
        }
    }

    // And a working directory for something that does not run is its own line.
    let error = expect_invalid("variables:\n  a:\n    value: one\n    working_directory: src\n");
    assert_eq!(error.field, "variables.a.working_directory");
    assert_eq!(error.location.line, 4, "{}", atomos_journal::said(&error));
}

#[test]
fn yaml_the_block_itself_cannot_hold_is_reported_as_the_block() {
    use atomos_config::schema::variables::block_of;

    let error =
        block_of(FILE, "variables:\n  a:\n    value: [one, two\n").expect_err("an unclosed list");
    let said = error.to_string();
    assert!(said.contains("the variables block"), "{said}");
    assert!(said.contains("gw.atomos.yaml:"), "and where it is: {said}");
}

#[test]
fn a_value_may_be_anything_yaml_can_hold() {
    // Q-069: simple values, lists to loop over, tables, and tables inside lists.
    // The order a scalar is read in is YAML's own: a truth, then a number, then a
    // decimal, then text -- so `2.4.1` is text because it is none of the others.
    use std::collections::BTreeMap;

    use atomos_config::schema::variables::{Datum, From, block_of};

    let variables = block_of(
        FILE,
        indoc! {"
            variables:
              on:
                value: true
              workers:
                value: 8
              ratio:
                value: 1.5
              release:
                value: 2.4.1
              admins:
                value:
                  - { name: ada, shell: /bin/bash }
                  - { name: grace }
        "},
    )
    .expect("every kind of value parses");

    let literal = |name: &str| match variables[name].value.from() {
        Some(From::Literal(datum)) => datum,
        other => panic!("{name} is {other:?}"),
    };
    assert_eq!(literal("on"), Datum::Truth(true));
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
fn a_statement_inside_the_variables_block_is_refused_like_a_reference() {
    // Everything is resolved in one pass, so the block itself holds values and
    // not the language that uses them.
    use atomos_config::schema::variables::block_of;

    let error = block_of(
        FILE,
        "variables:\n  a:\n    value: \"{% if true %}x{% endif %}\"\n",
    )
    .expect_err("a statement in the block");
    assert!(
        error.to_string().contains("resolved once"),
        "{}",
        atomos_journal::said(&error)
    );
}

#[test]
fn only_output_is_parsed_and_only_as_yaml() {
    // A written value is already YAML; parsing it again is a misunderstanding
    // worth naming. And the format list is closed: a format nothing reads is a
    // refusal here rather than a surprise at a build.
    let error = expect_invalid("variables:\n  a:\n    value: { x: 1 }\n    parse: yaml\n");
    assert_eq!(error.field, "variables.a.parse");

    assert!(
        alone("variables:\n  a:\n    file: x.json\n    parse: json\n").is_err(),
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
            atomos_journal::said(&refused).contains(&format!(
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
