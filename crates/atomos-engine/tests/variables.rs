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

use atomos_config::schema::variables::Variable;
use atomos_engine::variables::{self, Had, Resolved};
use atomos_template::Value;
use atomos_yaml::Spanned;

/// A text value, as a test writes one.
fn text(value: &str) -> Value {
    Value::Text(value.to_owned())
}

/// A directory of this test's own, so two tests cannot see each other's files,
/// and gone when the test is: every run of the suite made two dozen more.
struct Beside(tempfile::TempDir);

impl std::ops::Deref for Beside {
    type Target = Path;
    fn deref(&self) -> &Path {
        self.0.path()
    }
}

fn beside(named: &str) -> Beside {
    Beside(
        tempfile::Builder::new()
            .prefix(&format!("atomos-variables-{named}-"))
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the test's own"),
    )
}

/// The block, as `block_of` would have read it.
fn block(source: &str) -> BTreeMap<String, Spanned<Variable>> {
    atomos_config::schema::variables::block_of("gw.yaml", source).expect("the block parses")
}

fn resolve(source: &str, beside: &Path) -> Resolved {
    variables::resolve("gw.yaml", &block(source), beside, None)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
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

    assert_eq!(resolved.values["written"], text("in the file"));
    // Trimmed of its final line break, which every file and every command ends
    // with and no value means.
    assert_eq!(resolved.values["read"], text("2.4.1"));
    // An argument list, not a string that gets split: the arguments arrive as
    // they were written and a space is not a separator (§15.7).
    assert_eq!(resolved.values["printed"], text("one two"));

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

    let Value::Text(here) = &resolved.values["here"] else {
        panic!("a path is text");
    };
    let Value::Text(there) = &resolved.values["there"] else {
        panic!("a path is text");
    };
    // The configuration's own directory unless the declaration names another.
    assert!(
        here.ends_with(
            directory
                .file_name()
                .expect("a name")
                .to_str()
                .expect("text")
        ),
        "{here:?}"
    );
    assert!(there.ends_with("/source"), "{there:?}");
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
        "gw.yaml",
        &block(
            "\
variables:
  inherited:
    command: [/usr/bin/printenv, HOME]
",
        ),
        &directory,
        None,
    )
    .expect_err("nothing this process holds is in the child");
    assert!(
        error.to_string().contains("inherited"),
        "{}",
        atomos_error::said(&error)
    );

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
    assert_eq!(locale.values["locale"], text("C.UTF-8"));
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
    assert_eq!(resolved.values["asked"], text(""));
}

#[test]
fn a_command_that_fails_stops_the_build_and_says_what_it_said() {
    let directory = beside("failing");
    let refused = variables::resolve(
        "gw.yaml",
        &block(
            "\
variables:
  broken:
    command: [/bin/ls, /nowhere/at/all]
",
        ),
        &directory,
        None,
    )
    .expect_err("a command that fails is a build that does not start");
    let said = refused.to_string();
    // At the program, where the command is written (§6).
    assert!(said.starts_with("gw.yaml:3:15: "), "{said}");
    assert!(said.contains("broken"), "{said}");
    assert!(said.contains("/bin/ls /nowhere/at/all"), "{said}");
    // And what it said: the path is in the command too, but this is only in
    // what `ls` wrote on its standard error.
    assert!(said.contains("cannot access"), "{said}");
    assert!(
        said.contains("nothing was built"),
        "and that nothing happened afterwards: {said}"
    );
}

#[test]
fn a_program_that_is_not_there_is_named_rather_than_guessed_at() {
    let directory = beside("absent");
    let error = variables::resolve(
        "gw.yaml",
        &block(
            "\
variables:
  absent:
    command: [/usr/bin/atomos-no-such-program, --version]
",
        ),
        &directory,
        None,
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
fn a_directory_that_is_not_one_is_said_rather_than_the_program() {
    // And pointed at where the directory is written, not where the program is:
    // the program is fine.
    let directory = beside("nowhere");
    let error = variables::resolve(
        "gw.yaml",
        &block(
            "\
variables:
  here:
    command: [/usr/bin/true]
    working_directory: ./nowhere
",
        ),
        &directory,
        None,
    )
    .expect_err("nowhere to run");
    let said = error.to_string();
    assert!(said.starts_with("gw.yaml:4:24: "), "{said}");
    assert!(said.contains("which is not a directory"), "{said}");
}

#[test]
fn a_file_that_is_a_pipe_or_a_device_is_refused_rather_than_read_from() {
    // A named pipe opened for reading waits for a writer that never comes,
    // and a device gives for as long as it likes: neither is a value.
    let directory = beside("not-a-file");
    atomos_syscall::fs::mknodat(
        atomos_syscall::fs::CWD,
        directory.join("pipe"),
        atomos_syscall::fs::FileType::Fifo,
        atomos_syscall::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .expect("a named pipe");
    for (path, column) in [("./pipe", 11), ("/dev/zero", 11)] {
        let error = variables::resolve(
            "gw.yaml",
            &block(&format!("variables:\n  v:\n    file: {path}\n")),
            &directory,
            None,
        )
        .expect_err("not a file");
        let said = error.to_string();
        assert!(said.starts_with(&format!("gw.yaml:3:{column}: ")), "{said}");
        assert!(said.contains("not a file"), "{said}");
    }
}

#[test]
fn a_value_larger_than_any_a_configuration_holds_is_refused_where_it_came_from() {
    // A file a byte past the bound, and a command that prints without end:
    // neither is held until the memory runs out, and the command is stopped
    // rather than waited for.
    let directory = beside("too-much");
    std::fs::File::create(directory.join("large"))
        .and_then(|file| file.set_len((16 << 20) + 1))
        .expect("a large file");
    let started = std::time::Instant::now();
    for (source, at) in [
        ("file: ./large", "gw.yaml:3:11: "),
        ("command: [/usr/bin/yes]", "gw.yaml:3:15: "),
        ("command: [/usr/bin/sh, -c, 'yes >&2']", "gw.yaml:3:15: "),
        // A little past the bound, and then done: it ends before anything
        // could stop it, and what was read of it is cut off, not a value.
        (
            "command: [/usr/bin/head, -c, '16777300', /dev/zero]",
            "gw.yaml:3:15: ",
        ),
    ] {
        let error = variables::resolve(
            "gw.yaml",
            &block(&format!("variables:\n  v:\n    {source}\n")),
            &directory,
            None,
        )
        .expect_err("more than a value");
        let said = error.to_string();
        assert!(said.starts_with(at), "{said}");
        assert!(said.contains("more than 16 MiB"), "{said}");
    }
    assert!(
        started.elapsed() < std::time::Duration::from_secs(60),
        "stopped, not waited for"
    );
}

#[test]
fn a_value_of_exactly_the_bound_is_a_value() {
    // 16 MiB is the most a value holds, and a value may hold the most.
    let directory = beside("the-bound");
    std::fs::File::create(directory.join("bound"))
        .and_then(|file| file.set_len(16 << 20))
        .expect("a file of the bound");
    for source in [
        "file: ./bound",
        "command: [/usr/bin/head, -c, '16777216', /dev/zero]",
    ] {
        let resolved = resolve(&format!("variables:\n  v:\n    {source}\n"), &directory);
        let Value::Text(held) = &resolved.values["v"] else {
            panic!("{source}: {:?}", resolved.how);
        };
        assert_eq!(held.len(), 16 << 20, "{source}");
    }
}

#[test]
fn a_file_that_cannot_be_read_names_the_file_and_the_variable() {
    let directory = beside("unreadable");
    let error = variables::resolve(
        "gw.yaml",
        &block(
            "\
variables:
  missing:
    file: VERSION
",
        ),
        &directory,
        None,
    )
    .expect_err("there is no such file");
    let said = error.to_string();
    assert!(said.starts_with("gw.yaml:3:11: "), "at the path: {said}");
    assert!(said.contains("missing"), "{said}");
    assert!(said.contains("VERSION"), "{said}");
}

#[test]
fn output_with_several_lines_is_text_a_template_can_take_apart() {
    // Q-069: string processing of a command's output is the point, so a value
    // with line breaks is a value, and `lines`, `split` and `trim` take it apart.
    let directory = beside("several-lines");
    std::fs::write(directory.join("HOSTS"), "alpha\nbeta\ngamma\n").expect("a file");
    let resolved = resolve(
        "\
variables:
  hosts:
    file: HOSTS
",
        &directory,
    );
    assert_eq!(resolved.values["hosts"], text("alpha\nbeta\ngamma"));

    let rendered = variables::rendered(
        "gw.yaml",
        "count: {{ hosts | lines | length }}\nlast: {{ (hosts | lines | list)[2] }}\n",
        &resolved,
    )
    .expect("it renders");
    // The last line is text, and printed as one value: in quotes (Q-101).
    assert_eq!(rendered, "count: 3\nlast: \"gamma\"\n");
}

#[test]
fn a_number_is_detected_only_where_it_would_print_the_same() {
    // Arithmetic needs numbers, and a command prints text. Text that is written
    // the way a number prints becomes one -- and nothing else does, so that
    // `{{ value }}` always prints exactly what the command said: `0123` would
    // print as 123, so it stays text.
    let directory = beside("numbers");
    for (file, contents) in [
        ("WHOLE", "16\n"),
        ("NEGATIVE", "-3\n"),
        ("DECIMAL", "1.5\n"),
        ("PADDED", "0123\n"),
        ("SIGNED", "+4\n"),
        ("VERSION", "2.4.1\n"),
        ("TRAILING", "1.50\n"),
    ] {
        std::fs::write(directory.join(file), contents).expect("a file");
    }
    let resolved = resolve(
        "\
variables:
  whole: { file: WHOLE }
  negative: { file: NEGATIVE }
  decimal: { file: DECIMAL }
  padded: { file: PADDED }
  signed: { file: SIGNED }
  version: { file: VERSION }
  trailing: { file: TRAILING }
",
        &directory,
    );
    assert_eq!(resolved.values["whole"], Value::Number(16));
    assert_eq!(resolved.values["negative"], Value::Number(-3));
    assert_eq!(resolved.values["decimal"], Value::Decimal(1.5));
    for kept_as_text in ["padded", "signed", "version", "trailing"] {
        assert!(
            matches!(resolved.values[kept_as_text], Value::Text(_)),
            "{kept_as_text} would not print the same as a number"
        );
    }
}

#[test]
fn arithmetic_works_on_numbers_and_fails_on_text() {
    // "Arithmetic on automatically detected numbers, with an error on strings"
    // (Q-069): a number from a command multiplies; text in arithmetic is a
    // build that stops, naming the line, rather than a string concatenated by
    // accident.
    let directory = beside("arithmetic");
    let resolved = resolve(
        "\
variables:
  cores:
    command: [/bin/echo, \"8\"]
  factor:
    value: 2
  name:
    value: gw
",
        &directory,
    );
    let rendered = variables::rendered("gw.yaml", "workers: {{ cores * factor + 1 }}\n", &resolved)
        .expect("numbers add up");
    assert_eq!(rendered, "workers: 17\n");

    let error = variables::rendered("gw.yaml", "workers: {{ name * factor + 1 }}\n", &resolved)
        .expect_err("text is not a number");
    let said = error.to_string();
    assert!(
        said.starts_with("gw.yaml:1:13: invalid operation"),
        "{said}"
    );
}

#[test]
fn the_rendered_configuration_is_the_one_that_is_parsed() {
    let directory = beside("rendered");
    let source = "\
variables:
  who:
    value: the one in the cupboard
description: \"{{ who }}\"
";
    let resolved = resolve(source, &directory);
    let rendered = variables::rendered("gw.yaml", source, &resolved).expect("it renders");
    assert!(rendered.contains("description: \"the one in the cupboard\""));

    let config =
        atomos_config::recommended::alone("gw.atomos.yaml", "gw", &rendered).expect("and reads");
    assert_eq!(
        config.description.as_ref().map(|d| d.value.as_str()),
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

impl atomos_modulekit::module::Module for Says {
    fn id(&self) -> atomos_modulekit::module::ModuleId {
        atomos_modulekit::module::ModuleId::new("says")
    }
    fn steps(
        &self,
        config: &atomos_config::schema::Config,
        _: &atomos_modulekit::material::Generated,
    ) -> Result<Vec<atomos_modulekit::step::Step>, atomos_modulekit::module::Error> {
        Ok(vec![
            atomos_modulekit::step::Step::new(
                atomos_modulekit::module::ModuleId::new("says"),
                "say what this is",
                atomos_modulekit::limit::Limit::minutes(1),
            )
            .with(
                "description",
                config
                    .description
                    .as_ref()
                    .map_or_default(|d| d.value.clone()),
            ),
        ])
    }
    fn run(
        &self,
        _: &atomos_modulekit::step::Step,
        _: &mut atomos_modulekit::build::Build<'_>,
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
variables:
  who:
    value: {value}
description: \"{{{{ who }}}}\"
"
        );
        let resolved = resolve(&source, &directory);
        let rendered = variables::rendered("gw.yaml", &source, &resolved).expect("it renders");
        let config =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", &rendered).expect("it reads");
        let registry = atomos_modulekit::registry::Registry::new(vec![Box::new(Says)], |_| {
            atomos_modulekit::registry::Derived::new(1, false)
        })
        .expect("one module");
        let plan =
            atomos_engine::plan::derive(&config, &registry, &atomos_engine::plan::Auxiliary::new())
                .expect("a plan");
        atomos_engine::plan::steps_of(&plan, atomos_modulekit::module::ModuleId::new("says"))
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
fn a_loop_writes_the_configuration_a_list_describes() {
    // The full language (Q-069): a list of tables, walked by a loop, becomes a
    // block of YAML. What the rest of the tool sees is the text it produced.
    let directory = beside("loop");
    let source = "\
variables:
  admins:
    value:
      - { name: ada, shell: /bin/bash }
      - { name: grace, shell: /bin/zsh }
users:
{%- for admin in admins %}
  - name: {{ admin.name }}
    shell: {{ admin.shell }}
    service: false
{%- endfor %}
";
    let resolved = resolve(source, &directory);
    let rendered = variables::rendered("gw.yaml", source, &resolved).expect("it renders");
    let config =
        atomos_config::recommended::alone("gw.atomos.yaml", "gw", &rendered).expect("and reads");
    let names: Vec<&str> = config
        .users
        .iter()
        .map(|user| user.name.value.as_str())
        .collect();
    assert_eq!(names, ["ada", "grace"]);
}

#[test]
fn a_name_nothing_declared_is_a_refusal_naming_the_file_and_the_line() {
    // The file, line and column, and the name: "undefined value" on its own
    // would name nothing (§6).
    let error = variables::rendered(
        "gw.yaml",
        "description: \"{{ nobody }}\"\n",
        &Resolved::default(),
    )
    .expect_err("an undefined variable");
    assert_eq!(
        error.to_string(),
        "gw.yaml:1:18: `nobody` is not set, and no name is"
    );
}

#[test]
fn a_configuration_with_no_template_syntax_is_returned_untouched() {
    // The common case, and it must not depend on a template engine agreeing
    // with YAML about braces: nothing is rendered when there is nothing to
    // render.
    let source = "description: a { b } c\n";
    let same = variables::rendered("gw.yaml", source, &Resolved::default()).expect("no change");
    assert_eq!(same, source);
}

#[test]
fn a_variable_that_the_check_step_would_have_refused_is_refused_here_too() {
    // The check step makes exactly one source present, so neither of these can
    // reach a build through the command line. They can reach this function
    // through a caller that skipped the check, and a guess there would be a
    // value nobody wrote — so both are refusals.
    // Each one a variable the check step saw, changed after it looked.
    let directory = beside("unchecked");
    let mut sourceless = block("variables:\n  nothing:\n    value: 1\n");
    if let Some(variable) = sourceless.get_mut("nothing") {
        variable.value.value = None;
    }
    let error = variables::resolve("gw.yaml", &sourceless, &directory, None)
        .expect_err("a variable with no source");
    assert!(
        error.to_string().contains("nothing"),
        "{}",
        atomos_error::said(&error)
    );
    // Where the variable is, since it has no part of its own that failed.
    assert!(
        error.to_string().starts_with("gw.yaml:3:"),
        "{}",
        atomos_error::said(&error)
    );

    let mut empty = block("variables:\n  empty:\n    command: [/usr/bin/true]\n");
    if let Some(variable) = empty.get_mut("empty") {
        variable.value.command = Some(Vec::new());
    }
    let error = variables::resolve("gw.yaml", &empty, &directory, None)
        .expect_err("a command with no program in it");
    assert!(
        error.to_string().contains("empty"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn output_that_is_not_text_is_refused_as_such() {
    // A value goes into a YAML file and from there into an image. Bytes that are
    // not text would be a value nobody can read in a file everybody reads.
    let directory = beside("not-text");
    let error = variables::resolve(
        "gw.yaml",
        &block(
            "\
variables:
  bytes:
    command: [/usr/bin/printf, \"\\\\377\"]
",
        ),
        &directory,
        None,
    )
    .expect_err("not UTF-8");
    let said = error.to_string();
    assert!(said.contains("bytes"), "{said}");
    assert!(said.contains("not text"), "{said}");
}

#[test]
fn every_kind_of_literal_reaches_the_template_and_the_log() {
    // Q-069: a truth, a decimal, a table and a list of tables are all values a
    // template can use, and each has a line in the build log that says what it
    // is rather than dumping it.
    let directory = beside("literals");
    let resolved = resolve(
        "\
variables:
  on:
    value: true
  ratio:
    value: 0.5
  owner:
    value: { name: ada, uid: 1000 }
  admins:
    value:
      - { name: ada }
      - { name: grace }
",
        &directory,
    );
    let rendered = variables::rendered(
        "gw.yaml",
        "{% if on %}a: {{ ratio * 4 }}\nb: \"{{ owner.name }}:{{ owner.uid }}\"\nc: {{ admins | map(attribute='name') | join(',') }}{% endif %}\n",
        &resolved,
    )
    .expect("it renders");
    assert_eq!(rendered, "a: 2.0\nb: \"ada:1000\"\nc: \"ada,grace\"\n");
}

#[test]
fn structured_output_becomes_a_table_a_template_can_walk() {
    // Q-073: `parse: yaml` reads what a command printed as YAML -- and JSON,
    // which is YAML -- so machine-readable output is a value, not a string to
    // cut up by hand.
    let directory = beside("structured");
    std::fs::write(directory.join("hosts.yaml"), "- alpha\n- beta\n").expect("a file");
    let resolved = resolve(
        "\
variables:
  release:
    command: [/bin/echo, '{\"version\": \"1.2\", \"tags\": [\"stable\", \"lts\"], \"build\": 7}']
    parse: yaml
  hosts:
    file: hosts.yaml
    parse: yaml
",
        &directory,
    );
    let rendered = variables::rendered(
        "gw.yaml",
        "a: {{ release.version }}\nb: {{ release.tags | join(',') }}\nc: {{ release.build + 1 }}\nd: {{ hosts | length }}\n",
        &resolved,
    )
    .expect("it renders");
    // The version is text in what the command printed, and stays text.
    assert_eq!(rendered, "a: \"1.2\"\nb: \"stable,lts\"\nc: 8\nd: 2\n");
}

#[test]
fn output_that_is_not_what_it_was_said_to_be_is_refused_at_the_variable() {
    // A broken answer is an error where it happened, naming what gave it --
    // not a mystery three templates later.
    let directory = beside("unparsable");
    for printed in ["{\"broken\":", ""] {
        let source = format!(
            "variables:\n  info:\n    command: [/usr/bin/printf, '{printed}']\n    parse: yaml\n"
        );
        let error = variables::resolve("gw.yaml", &block(&source), &directory, None)
            .expect_err("not a value YAML can hold");
        let said = error.to_string();
        assert!(said.starts_with("gw.yaml:4:12: "), "at `parse`: {said}");
        assert!(said.contains("info"), "{said}");
        assert!(
            said.contains("/usr/bin/printf"),
            "names the command: {said}"
        );
        assert!(said.contains("parse: yaml"), "and what to do: {said}");
        // The parser's words about the output, without its excerpt: that names
        // the output `<input>`, and its own `error:` would be the second one.
        assert!(!said.contains("<input>"), "{said}");
        assert!(!said.contains("error:"), "{said}");
    }

    // A null is YAML and no value: said as what it is in the output, not as
    // the type it did not fit.
    let error = variables::resolve(
        "gw.yaml",
        &block("variables:\n  info:\n    command: [/usr/bin/printf, '[1, ~]']\n    parse: yaml\n"),
        &directory,
        None,
    )
    .expect_err("a null is no value");
    let said = error.to_string();
    assert!(said.contains("a null"), "{said}");
    assert!(!said.contains("Datum"), "{said}");
}

/// A variable of `gw.yaml` a literal or a command fills, as a record
/// names it.
fn recorded(name: &str, from: &str, value: serde_json::Value) -> atomos_engine::manifest::Variable {
    atomos_engine::manifest::Variable {
        file: "gw.yaml".to_owned(),
        name: name.to_owned(),
        from: from.to_owned(),
        value,
        sha256: None,
    }
}

/// A variable of `gw.yaml` a file fills, as a record names it: by the
/// SHA-256 of `bytes`, the file's.
fn recorded_file(name: &str, from: &str, bytes: &[u8]) -> atomos_engine::manifest::Variable {
    atomos_engine::manifest::Variable {
        sha256: Some(hex::encode(atomos_cryptography::digest::sha256(bytes))),
        ..recorded(name, from, serde_json::Value::Null)
    }
}

/// The block of a literal, a file and a command that cannot run: what a
/// build from a record resolves without running anything.
const NOTHING_TO_RUN: &str = "\
variables:
  revision:
    command: [/usr/bin/atomos-no-such-program, rev-parse, HEAD]
  release:
    file: VERSION
    parse: yaml
  site:
    value: berlin
";

/// The file `release` reads in [`NOTHING_TO_RUN`].
const VERSION: &str = "{major: 2, ratio: 1.5, names: [a, b], stable: true}\n";

/// Verifies: REQ-BUILD-708, REQ-BUILD-717. Technique: equivalence
/// partitioning over a variable's origin -- a literal, a file, a command
/// -- in a build from a record, and over the file -- as recorded,
/// changed, gone. Oracle: Q-328 ("a second build uses that list alone")
/// and REQ-BUILD-717 -- what a command filled is the
/// record's value, exact in its kind, the command not run; a file is read
/// again and held to the record's SHA-256, refused naming both where it
/// differs; a literal is the configuration's.
#[test]
fn a_build_from_a_record_takes_a_command_s_value_and_holds_a_file_to_its_digest() {
    let directory = beside("from-a-record");
    std::fs::write(directory.join("VERSION"), VERSION).expect("the file");
    // The program is not there: run, it is an error.
    let record = [
        recorded(
            "revision",
            "/usr/bin/atomos-no-such-program rev-parse HEAD",
            serde_json::json!("0123abc"),
        ),
        recorded_file("release", "the file VERSION", VERSION.as_bytes()),
        recorded("site", "a literal", serde_json::json!("hamburg")),
    ];
    let resolve = |record: &[atomos_engine::manifest::Variable]| {
        variables::resolve("gw.yaml", &block(NOTHING_TO_RUN), &directory, Some(record))
    };
    let resolved =
        resolve(&record).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(resolved.values["revision"], text("0123abc"));
    assert_eq!(
        resolved.values["release"],
        Value::Table(BTreeMap::from([
            ("major".to_owned(), Value::Number(2)),
            ("names".to_owned(), Value::List(vec![text("a"), text("b")])),
            ("ratio".to_owned(), Value::Decimal(1.5)),
            ("stable".to_owned(), Value::Truth(true)),
        ]))
    );
    // The literal is the configuration's, whatever the record says: it is
    // held to the record with the plan, as the configuration is.
    assert_eq!(resolved.values["site"], text("berlin"));
    let how: Vec<(&str, &str, Had)> = resolved
        .how
        .iter()
        .map(|filled| (filled.name.as_str(), filled.from.as_str(), filled.had))
        .collect();
    assert_eq!(
        how,
        [
            ("release", "the file VERSION", Had::Held),
            (
                "revision",
                "/usr/bin/atomos-no-such-program rev-parse HEAD",
                Had::Taken
            ),
            ("site", "a literal", Had::Written),
        ]
    );
    // Another file than the record's build read: refused at `file:`,
    // naming both digests.
    let changed = "{major: 3}\n";
    std::fs::write(directory.join("VERSION"), changed).expect("the file changed");
    let sha256 = |bytes: &str| hex::encode(atomos_cryptography::digest::sha256(bytes.as_bytes()));
    assert_eq!(
        resolve(&record).expect_err("another file").to_string(),
        format!(
            "gw.yaml:5:11: the variable \"release\" reads the file VERSION, whose SHA-256 is {} \
             now, and the record's build read one of {}: a build from a record takes its inputs \
             as they were recorded (Q-328)",
            sha256(changed),
            sha256(VERSION)
        )
    );
    // And none: the file is read, as it is the project's source.
    std::fs::remove_file(directory.join("VERSION")).expect("the file gone");
    assert!(matches!(
        *resolve(&record).expect_err("no file").error,
        variables::Error::Unreadable { .. }
    ));
    // Without the record, the same block runs the command, which is not
    // there.
    std::fs::write(directory.join("VERSION"), VERSION).expect("the file again");
    assert!(matches!(
        *variables::resolve("gw.yaml", &block(NOTHING_TO_RUN), &directory, None)
            .expect_err("run")
            .error,
        variables::Error::Unstartable { .. }
    ));
}

/// Verifies: REQ-BUILD-708. Technique: equivalence partitioning over how a
/// declaration and the record part -- a name the record lacks, another
/// command, another file, another kind of origin, a value that is none.
/// Oracle: Q-328 -- refused before anything is read or run, at the
/// declaration, naming both origins and no value.
#[test]
fn a_build_from_a_record_refuses_a_variable_the_record_does_not_name_so() {
    let directory = beside("not-as-recorded");
    let refused = |record: &[atomos_engine::manifest::Variable]| {
        variables::resolve(
            "gw.yaml",
            &block("variables:\n  revision:\n    command: [/usr/bin/git, rev-parse, HEAD]\n"),
            &directory,
            Some(record),
        )
        .expect_err("refused")
        .to_string()
    };
    assert_eq!(
        refused(&[]),
        "gw.yaml:3:5: the variable \"revision\" is declared now, and the record has none of that \
         name: a build from a record takes no input it does not name (Q-328)"
    );
    for (then, what) in [
        ("/usr/bin/git rev-parse HEAD~1", "another command"),
        ("the file REVISION", "a file"),
        ("a literal", "a literal"),
    ] {
        assert_eq!(
            refused(&[recorded("revision", then, serde_json::json!("abc"))]),
            format!(
                "gw.yaml:3:15: the variable \"revision\" is filled from /usr/bin/git rev-parse \
                 HEAD now, and the record's from {then}: a build from a record takes its inputs \
                 as they were recorded (Q-328)"
            ),
            "{what}"
        );
    }
    for written in [
        serde_json::Value::Null,
        serde_json::json!([1, null]),
        serde_json::json!({"a": null}),
        serde_json::json!(u64::MAX),
    ] {
        assert_eq!(
            refused(&[recorded(
                "revision",
                "/usr/bin/git rev-parse HEAD",
                written.clone()
            )]),
            "gw.yaml:3:5: the variable \"revision\" has no value in the record that a variable \
             holds -- `null`, or a whole number past 64 bits, somewhere in it",
            "{written}"
        );
    }
}

/// A private key's form, PEM's, as the tests below hand it to a variable:
/// made of its parts, so that no scanner of the tree takes it for a key.
fn a_private_key() -> String {
    let (begin, end) = ("-----BEGIN", "-----END");
    format!("{begin} OPENSSH PRIVATE KEY-----\nAAAAnot-a-key\n{end} OPENSSH PRIVATE KEY-----\n")
}

/// Verifies: REQ-BUILD-717. Technique: equivalence partitioning over a
/// variable's origin holding a private key's form -- a literal, a command,
/// a command's value a record names, a file -- with a build from a record
/// and without. Oracle: REQ-BUILD-717 -- a literal's
/// or a command's value with a private key's form is refused by every
/// build, naming the vault; a file is recorded by its SHA-256 alone, so
/// one holding a key is no value of the record.
#[test]
fn a_private_key_in_a_value_the_record_writes_whole_is_refused_naming_the_vault() {
    let directory = beside("keyed");
    let key = a_private_key();
    std::fs::write(directory.join("site.key"), &key).expect("the file");
    let refused = |source: &str, record: Option<&[atomos_engine::manifest::Variable]>| {
        let error =
            variables::resolve("gw.yaml", &block(source), &directory, record).expect_err("refused");
        assert!(
            matches!(*error.error, variables::Error::Keyed { .. }),
            "{source}"
        );
        error.to_string()
    };
    let literal = format!(
        "variables:\n  tls:\n    value: {}\n",
        serde_json::to_string(&key).expect("JSON")
    );
    let said = refused(&literal, None);
    assert!(
        said.starts_with("gw.yaml:3:5: the variable \"tls\", from a literal, holds a private key"),
        "{said}"
    );
    assert!(
        said.contains("atomos vault set <entry>") && said.contains("`vault:<entry>`"),
        "{said}"
    );
    assert!(!said.contains("not-a-key"), "the key is not said: {said}");
    let command = format!(
        "variables:\n  tls:\n    command: [/usr/bin/cat, {}]\n",
        directory.join("site.key").display()
    );
    let said = refused(&command, None);
    assert!(
        said.starts_with("gw.yaml:3:15: the variable \"tls\", from /usr/bin/cat "),
        "{said}"
    );
    // Taken from a record that names it -- one changed by hand, as no
    // build writes one -- the same.
    let from = format!("/usr/bin/cat {}", directory.join("site.key").display());
    refused(
        &command,
        Some(&[recorded("tls", &from, serde_json::json!(key))]),
    );
    // In a list or a table, the same.
    refused(
        &format!(
            "variables:\n  tls:\n    value: {{ keys: [{}] }}\n",
            serde_json::to_string(&key).expect("JSON")
        ),
        None,
    );
    // A file is the project's source, and its record its digest: read.
    let file = "variables:\n  tls:\n    file: site.key\n";
    let resolved = variables::resolve("gw.yaml", &block(file), &directory, None)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(resolved.values["tls"], text(key.trim_end()));
    let written = variables::written("gw.yaml", &resolved.how[0]);
    assert_eq!(
        written,
        recorded_file("tls", "the file site.key", key.as_bytes())
    );
}

/// Verifies: REQ-BUILD-717. Technique: equivalence partitioning over a
/// variable's origin -- a literal, a file, a command -- with a build from
/// a record and without. Oracle: REQ-BUILD-717 -- no
/// value of a variable goes into a log line; each is named, with where it
/// came from and how it was had.
#[test]
fn the_log_names_each_variable_and_where_it_came_from_and_never_its_value() {
    atomos_testkit::heard::listen();
    let directory = beside("logged");
    std::fs::write(directory.join("SECRET"), "file-value-qx7\n").expect("the file");
    let source = "\
variables:
  logged_literal:
    value: literal-value-qx7
  logged_file:
    file: SECRET
  logged_command:
    command: [/usr/bin/printf, '%s%s', command-, value-qx7]
";
    let resolved = variables::resolve("gw.yaml", &block(source), &directory, None)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let record: Vec<_> = resolved
        .how
        .iter()
        .map(|filled| variables::written("gw.yaml", filled))
        .collect();
    variables::resolve("gw.yaml", &block(source), &directory, Some(&record))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let logged: Vec<String> = atomos_testkit::heard::heard()
        .into_iter()
        .map(|(_, line)| line)
        .filter(|line| line.contains("logged_"))
        .collect();
    let said = |start: &str| logged.iter().filter(|line| line.starts_with(start)).count();
    let printf = "/usr/bin/printf %s%s command- value-qx7";
    for (start, times) in [
        ("the variable logged_literal: a literal, in ".to_owned(), 2),
        (
            "the variable logged_file: read from the file SECRET, in ".to_owned(),
            1,
        ),
        (
            "the variable logged_file: read from the file SECRET, held to the record's SHA-256, \
             in "
            .to_owned(),
            1,
        ),
        (
            format!("the variable logged_command: printed by {printf}, in "),
            1,
        ),
        (
            format!(
                "the variable logged_command: taken from the record, as {printf} printed it, in "
            ),
            1,
        ),
    ] {
        assert_eq!(said(&start), times, "{start}: {logged:#?}");
    }
    // The command's arguments are where it came from; what it printed, its
    // value, is said in no line -- nor the literal's or the file's.
    for value in ["literal-value-qx7", "file-value-qx7", "command-value-qx7"] {
        assert!(
            !logged.iter().any(|line| line.contains(value)),
            "{value}: {logged:#?}"
        );
    }
    // And the record names the file by its digest alone.
    assert_eq!(
        record
            .iter()
            .map(|one| (one.name.as_str(), one.value.clone()))
            .collect::<Vec<_>>(),
        [
            ("logged_command", serde_json::json!("command-value-qx7")),
            ("logged_file", serde_json::Value::Null),
            ("logged_literal", serde_json::json!("literal-value-qx7")),
        ]
    );
}

/// Verifies: REQ-BUILD-708. Technique: equivalence partitioning over a
/// value's kinds -- text, a whole number, a decimal and a whole one, a
/// truth, a list, a table, and one inside another. Oracle: specification
/// (docs/build/manifest.md, `variables`) -- each written as JSON's own kind
/// of it, and read back through its text as itself.
#[test]
fn a_value_of_every_kind_is_recorded_as_json_s_kind_of_it_and_read_back() {
    let table = BTreeMap::from([
        ("a".to_owned(), Value::Number(1)),
        ("b".to_owned(), Value::List(vec![Value::Truth(false)])),
    ]);
    for (value, written) in [
        (
            Value::Text("office".to_owned()),
            serde_json::json!("office"),
        ),
        (Value::Number(-3), serde_json::json!(-3)),
        (Value::Decimal(2.5), serde_json::json!(2.5)),
        (Value::Decimal(2.0), serde_json::json!(2.0)),
        (Value::Truth(true), serde_json::json!(true)),
        (
            Value::List(vec![Value::Number(1), Value::Text("x".to_owned())]),
            serde_json::json!([1, "x"]),
        ),
        (
            Value::Table(table),
            serde_json::json!({"a": 1, "b": [false]}),
        ),
    ] {
        assert_eq!(variables::recorded(&value), written, "{value:?}");
        let text = written.to_string();
        let read: serde_json::Value = serde_json::from_str(&text).expect("JSON");
        let back = variables::recalled(&read).expect("a value");
        assert_eq!(format!("{back:?}"), format!("{value:?}"), "{text}");
    }
}

/// A value a template holds, of any kind and depth.
fn any_value() -> impl proptest::strategy::Strategy<Value = Value> {
    use proptest::prelude::{Just, any, prop_oneof};
    use proptest::strategy::Strategy as _;
    let leaf = prop_oneof![
        any::<String>().prop_map(Value::Text),
        any::<i64>().prop_map(Value::Number),
        any::<f64>()
            .prop_filter("a decimal a variable holds is finite", |number| {
                number.is_finite()
            })
            .prop_map(Value::Decimal),
        any::<bool>().prop_map(Value::Truth),
        Just(Value::List(Vec::new())),
    ];
    leaf.prop_recursive(3, 24, 4, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..4).prop_map(Value::List),
            proptest::collection::btree_map(any::<String>(), inner, 0..4).prop_map(Value::Table),
        ]
    })
}

proptest::proptest! {
    /// Verifies: REQ-BUILD-708. Technique: property. Oracle: the invariant
    /// that a record holds a value exactly -- written as the record writes
    /// it and read back through its JSON text, every value is itself, a
    /// whole number a whole number and a decimal a decimal of the same
    /// bits.
    #[test]
    fn a_value_written_into_a_record_reads_back_as_itself(value in any_value()) {
        let text = variables::recorded(&value).to_string();
        let read: serde_json::Value = serde_json::from_str(&text).expect("JSON");
        let back = variables::recalled(&read).expect("a value");
        let same = |one: &Value, other: &Value| format!("{one:?}") == format!("{other:?}");
        proptest::prop_assert!(same(&back, &value), "{back:?} and {value:?}");
    }
}
