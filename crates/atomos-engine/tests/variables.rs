// SPDX-License-Identifier: Apache-2.0

//! The resolution phase: what is looked up, when, and what it invalidates.
//!
//! Three things are worth proving and the third is the one that would otherwise
//! be assumed. A variable is filled from the three sources §14b names; a value
//! that could not be got is a refusal before anything is built rather than a
//! build with a hole in it; and **a changed variable changes the key of every
//! step it feeds**, because that is what makes the cache correct without the
//! cache knowing anything about variables.

use std::collections::BTreeMap;
use std::path::Path;

use atomos_config::schema::Variable;
use atomos_engine::variables::{self, Resolved};

/// A directory of this test's own, so two tests cannot see each other's files.
fn beside(named: &str) -> std::path::PathBuf {
    let directory =
        std::env::temp_dir().join(format!("atomos-variables-{named}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).expect("a directory of its own");
    directory
}

/// The block, as `block_of` would have read it.
fn block(source: &str) -> BTreeMap<String, Variable> {
    atomos_config::schema::variables::block_of("gw.yaml", source).expect("the block parses")
}

fn resolve(source: &str, beside: &Path) -> Resolved {
    variables::resolve(&block(source), beside).unwrap_or_else(|error| panic!("{error}"))
}

#[test]
fn a_literal_a_file_and_a_command_all_end_up_as_values() {
    let directory = beside("three");
    std::fs::write(directory.join("VERSION"), "2.4.1\n").expect("a file to read");

    let resolved = resolve(
        "\
variables:
  written:
    value: in the file
  read:
    file: VERSION
  printed:
    command: [/bin/echo, one, two]
",
        &directory,
    );

    assert_eq!(resolved.values["written"], "in the file");
    // Trimmed: a file with a trailing newline is the normal case, and a value
    // with one in it would put a line break inside a line of YAML.
    assert_eq!(resolved.values["read"], "2.4.1");
    // An argument list, not a string that gets split: the arguments arrive as
    // they were written and a space is not a separator (§15.7).
    assert_eq!(resolved.values["printed"], "one two");

    // And what each came from, for the build log: a value somebody has to trace
    // is a value whose source is written down beside it (§13).
    let how: Vec<(&str, &str)> = resolved
        .how
        .iter()
        .map(|filled| (filled.name.as_str(), filled.from.as_str()))
        .collect();
    assert_eq!(
        how,
        vec![
            ("printed", "/bin/echo one two"),
            ("read", "the file VERSION"),
            ("written", "a literal"),
        ]
    );
}

#[test]
fn a_command_runs_where_it_was_told_to_and_nowhere_else() {
    let directory = beside("working-directory");
    std::fs::create_dir_all(directory.join("source")).expect("a subdirectory");

    let resolved = resolve(
        "\
variables:
  here:
    command: [/bin/pwd]
  there:
    command: [/bin/pwd]
    working_directory: source
",
        &directory,
    );

    // The configuration's own directory unless the declaration names another.
    assert!(
        resolved.values["here"].ends_with(
            directory
                .file_name()
                .expect("a name")
                .to_str()
                .expect("text")
        ),
        "{:?}",
        resolved.values["here"]
    );
    assert!(
        resolved.values["there"].ends_with("/source"),
        "{:?}",
        resolved.values["there"]
    );
}

#[test]
fn a_command_runs_in_a_fixed_environment_and_inherits_nothing() {
    // What a program prints must not depend on the shell the build started in.
    // The proof is the sharpest one available: `printenv` exits non-zero when the
    // variable it is asked for is not there, and `HOME` is in every environment a
    // build is started from -- so asking for it and *failing* is what "inherits
    // nothing" looks like from the outside.
    let directory = beside("environment");
    assert!(
        std::env::var_os("HOME").is_some(),
        "this test needs an environment to not inherit"
    );

    let error = variables::resolve(
        &block(
            "\
variables:
  inherited:
    command: [/usr/bin/printenv, HOME]
",
        ),
        &directory,
    )
    .expect_err("nothing this process holds is in the child");
    assert!(error.to_string().contains("inherited"), "{error}");

    // And the locale is the one the build chose rather than the one the machine
    // happens to have, so what a command prints is the same everywhere.
    let locale = resolve(
        "\
variables:
  locale:
    command: [/usr/bin/printenv, LC_ALL]
",
        &directory,
    );
    assert_eq!(locale.values["locale"], "C.UTF-8");
}

#[test]
fn a_command_that_would_ask_a_question_reads_end_of_file() {
    // A build that stops on a prompt hangs in somebody's pipeline at three in
    // the morning. Standard input is closed rather than inherited, so a program
    // that reads it gets nothing and finishes.
    let directory = beside("no-question");
    let resolved = resolve(
        "\
variables:
  asked:
    command: [/usr/bin/cat]
",
        &directory,
    );
    assert_eq!(resolved.values["asked"], "");
}

#[test]
fn a_command_that_fails_stops_the_build_and_says_what_it_said() {
    let directory = beside("failing");
    let refused = variables::resolve(
        &block(
            "\
variables:
  broken:
    command: [/bin/ls, /nowhere/at/all]
",
        ),
        &directory,
    )
    .expect_err("a command that fails is a build that does not start");
    let said = refused.to_string();
    assert!(said.contains("broken"), "{said}");
    assert!(said.contains("/bin/ls /nowhere/at/all"), "{said}");
    assert!(
        said.contains("nothing was built"),
        "and that nothing happened afterwards: {said}"
    );
}

#[test]
fn a_program_that_is_not_there_is_named_rather_than_guessed_at() {
    let directory = beside("absent");
    let error = variables::resolve(
        &block(
            "\
variables:
  absent:
    command: [/usr/bin/atomos-no-such-program, --version]
",
        ),
        &directory,
    )
    .expect_err("a program that does not exist");
    let said = error.to_string();
    assert!(said.contains("/usr/bin/atomos-no-such-program"), "{said}");
    assert!(
        said.contains("PATH"),
        "and why it was not looked up: {said}"
    );
}

#[test]
fn a_file_that_cannot_be_read_names_the_file_and_the_variable() {
    let directory = beside("unreadable");
    let error = variables::resolve(
        &block(
            "\
variables:
  missing:
    file: VERSION
",
        ),
        &directory,
    )
    .expect_err("there is no such file");
    let said = error.to_string();
    assert!(said.contains("missing"), "{said}");
    assert!(said.contains("VERSION"), "{said}");
}

#[test]
fn a_value_with_a_line_break_in_it_is_refused() {
    // A value fills a field in a line of YAML. Two lines would move every line
    // after it, and then an error would be reported against a line nobody wrote.
    let directory = beside("two-lines");
    std::fs::write(directory.join("NOTES"), "one\ntwo\n").expect("a file with two lines");

    let error = variables::resolve(
        &block(
            "\
variables:
  notes:
    file: NOTES
",
        ),
        &directory,
    )
    .expect_err("two lines is not a value");
    let said = error.to_string();
    assert!(said.contains("notes"), "{said}");
    assert!(said.contains("2 lines"), "{said}");
}

#[test]
fn the_rendered_configuration_is_the_one_that_is_parsed() {
    let directory = beside("rendered");
    let source = "\
schema: 2
name: gw
variables:
  who:
    value: the one in the cupboard
description: \"{{ who }}\"
";
    let resolved = resolve(source, &directory);
    let rendered = variables::rendered("gw.yaml", source, &resolved).expect("it renders");
    assert!(rendered.contains("description: \"the one in the cupboard\""));

    let config = atomos_config::parse("gw.yaml", &rendered).expect("and parses");
    assert_eq!(
        config.description.as_deref(),
        Some("the one in the cupboard")
    );
}

/// A module whose step carries the description, which is where a variable's
/// value ends up in this test.
///
/// Written here rather than taken from the module library because this crate does
/// not know a single concrete module (§5), and the question does not need one: it
/// is whether a value that reached a field reaches the key of a step made from it.
struct Says;

impl atomos_modulekit::Module for Says {
    fn id(&self) -> &'static str {
        "says"
    }
    fn cache_epoch(&self) -> u64 {
        1
    }
    fn steps(
        &self,
        config: &atomos_config::Config,
        _: &atomos_modulekit::Generated,
    ) -> Result<Vec<atomos_modulekit::Step>, atomos_modulekit::module::Error> {
        Ok(vec![
            atomos_modulekit::Step::new("says", "say what this is").with(
                "description",
                config.description.clone().unwrap_or_default(),
            ),
        ])
    }
    fn run(
        &self,
        _: &atomos_modulekit::Step,
        _: &mut atomos_modulekit::Build<'_>,
    ) -> Result<(), atomos_modulekit::module::Error> {
        Ok(())
    }
}

#[test]
fn a_changed_variable_changes_the_key_of_every_step_it_feeds() {
    // §14b's own sentence, and the reason resolution is a phase rather than a
    // convenience: the variables are part of what the configuration *is*, so a
    // changed value reaches the cache key of everything derived from it without
    // the cache knowing that variables exist.
    let directory = beside("keys");
    let of = |value: &str| {
        let source = format!(
            "\
schema: 2
name: gw
variables:
  who:
    value: {value}
description: \"{{{{ who }}}}\"
"
        );
        let resolved = resolve(&source, &directory);
        let rendered = variables::rendered("gw.yaml", &source, &resolved).expect("it renders");
        let config = atomos_config::parse("gw.yaml", &rendered).expect("it parses");
        let mut registry = atomos_modulekit::Registry::new();
        registry.add(Box::new(Says)).expect("one module");
        let plan =
            atomos_engine::plan::derive(&config, &registry, &atomos_engine::plan::Auxiliary::new())
                .expect("a plan");
        atomos_engine::plan::steps_of(&plan, "says")
            .first()
            .expect("the step the description feeds")
            .key
    };

    assert_ne!(of("one thing"), of("another thing"));
    assert_eq!(
        of("one thing"),
        of("one thing"),
        "and the same value is the same step"
    );
}

#[test]
fn a_statement_in_a_configuration_is_refused_rather_than_run() {
    // A configuration says what the system *is*. A loop in it would be a step
    // list with an order somebody can get wrong, which is the one thing the
    // schema exists to prevent.
    let resolved = Resolved::default();
    for (source, what) in [
        ("name: {% for x in y %}{{ x }}{% endfor %}\n", "a statement"),
        ("name: gw {# and a comment #}\n", "a comment"),
    ] {
        let error = variables::rendered("gw.yaml", source, &resolved)
            .expect_err("neither belongs in a configuration");
        let said = error.to_string();
        assert!(said.contains(what), "{said}");
        assert!(said.contains("gw.yaml"), "{said}");
    }
}

#[test]
fn a_name_nothing_declared_is_a_refusal_naming_it_and_the_line() {
    // The renderer's own answer is "undefined value", which names neither the
    // variable nor where it is. §6 asks for both.
    let error = variables::rendered(
        "gw.yaml",
        "schema: 2\nname: gw\ndescription: \"{{ nobody }}\"\n",
        &Resolved::default(),
    )
    .expect_err("an undefined variable");
    let said = error.to_string();
    assert!(said.contains("nobody"), "{said}");
    assert!(said.contains("gw.yaml:3"), "and the line: {said}");
    assert!(
        said.contains("declares no variables"),
        "and what is available instead: {said}"
    );
}

#[test]
fn an_expression_is_not_a_variable_and_is_refused_as_one() {
    // A configuration says what the system *is*. `{{ a | upper }}` is a small
    // program, and the next question after allowing one is which filters exist.
    let mut resolved = Resolved::default();
    resolved.values.insert("who".to_owned(), "gw".to_owned());
    let error = variables::rendered("gw.yaml", "name: \"{{ who | upper }}\"\n", &resolved)
        .expect_err("an expression");
    let said = error.to_string();
    assert!(said.contains("expression"), "{said}");
    assert!(said.contains("declared: who"), "{said}");
}

#[test]
fn a_configuration_with_no_variables_is_returned_untouched() {
    // The common case, and it must not depend on a template engine being able to
    // parse a configuration file: nothing is rendered when there is nothing to
    // render.
    let source = "schema: 2\nname: gw\ndescription: a { b } c\n";
    let same = variables::rendered("gw.yaml", source, &Resolved::default()).expect("no change");
    assert_eq!(same, source);
}

#[test]
fn a_variable_that_the_check_step_would_have_refused_is_refused_here_too() {
    // The check step makes exactly one source present, so neither of these can
    // reach a build through the command line. They can reach this function
    // through a caller that skipped the check, and a guess there would be a
    // value nobody wrote — so both are refusals.
    let directory = beside("unchecked");
    let sourceless = Variable {
        value: None,
        file: None,
        command: None,
        working_directory: None,
    };
    let error = variables::resolve(
        &BTreeMap::from([("nothing".to_owned(), sourceless)]),
        &directory,
    )
    .expect_err("a variable with no source");
    assert!(error.to_string().contains("nothing"), "{error}");

    let empty = Variable {
        value: None,
        file: None,
        command: Some(Vec::new()),
        working_directory: None,
    };
    let error = variables::resolve(&BTreeMap::from([("empty".to_owned(), empty)]), &directory)
        .expect_err("a command with no program in it");
    assert!(error.to_string().contains("empty"), "{error}");
}

#[test]
fn output_that_is_not_text_is_refused_as_such() {
    // A value goes into a YAML file and from there into an image. Bytes that are
    // not text would be a value nobody can read in a file everybody reads.
    let directory = beside("not-text");
    let error = variables::resolve(
        &block(
            "\
variables:
  bytes:
    command: [/usr/bin/printf, \"\\\\377\"]
",
        ),
        &directory,
    )
    .expect_err("not UTF-8");
    let said = error.to_string();
    assert!(said.contains("bytes"), "{said}");
    assert!(said.contains("not text"), "{said}");
}
