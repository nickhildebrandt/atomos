// SPDX-License-Identifier: Apache-2.0

//! The resolution phase: what is looked up, when, and what it invalidates.
//!
//! Three things are worth proving and the third is the one that would otherwise
//! be assumed. A variable is filled from the three sources §14b names; a value
//! that could not be got is a refusal before anything is built rather than a
//! build with a hole in it; and **a changed variable changes the key of every
//! step it feeds**, because that is what makes the cache correct without the
//! cache knowing anything about variables.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use atomos_config::project;
use atomos_config::schema::variables::{Datum, Variable};
use atomos_config::substitution::Scope;
use atomos_engine::variables::{self, Resolved};
use atomos_yaml::Spanned;

/// A text value, as a test writes one.
fn text(value: &str) -> Datum {
    Datum::Text(value.to_owned())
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

/// The file's variables, as `declared` reads them.
fn declared(source: &str) -> Vec<Spanned<Variable>> {
    atomos_config::schema::variables::declared("gw.yaml", source).expect("the list reads")
}

fn resolve(source: &str, beside: &Path) -> Resolved {
    variables::resolve("gw.yaml", &declared(source), beside)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The machine `gw`'s file `source`, read with `values` for its variables:
/// `${name}` put in as decision 0282 T2 says.
fn machine_read_with(
    source: &str,
    values: &atomos_config::substitution::Values,
) -> project::ImageFile {
    project::image_with(
        "gw.atomos.yaml",
        source,
        &Scope {
            own: Some(values),
            project: None,
        },
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

#[test]
fn a_literal_a_file_and_a_command_all_end_up_as_values() {
    // §14b's three sources; technique: partition (a literal, a file, a
    // command); oracle: each value and the source the log names for it.
    let directory = beside("three");
    std::fs::write(directory.join("VERSION"), "2.4.1\n").expect("a file to read");

    let resolved = resolve(
        "\
variables:
  - name: written
    value: in the file
  - name: read
    file: VERSION
  - name: printed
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

    // And what each came from, for the build log, in the order the file
    // declares them: a value somebody has to trace is a value whose source is
    // written down beside it (§13).
    let how: Vec<(&str, &str)> = resolved
        .how
        .iter()
        .map(|filled| (filled.name.as_str(), filled.from.as_str()))
        .collect();
    assert_eq!(
        how,
        vec![
            ("written", "a literal"),
            ("read", "the file VERSION"),
            ("printed", "/bin/echo one two"),
        ]
    );
}

#[test]
fn a_command_runs_where_it_was_told_to_and_nowhere_else() {
    // §15.7 (the configuration's own directory unless the declaration names
    // another); technique: partition (no working directory, one named);
    // oracle: what `pwd` printed.
    let directory = beside("working-directory");
    std::fs::create_dir_all(directory.join("source")).expect("a subdirectory");

    let resolved = resolve(
        "\
variables:
  - name: here
    command: [/bin/pwd]
  - name: there
    command: [/bin/pwd]
    working_directory: source
",
        &directory,
    );

    let Datum::Text(here) = &resolved.values["here"] else {
        panic!("a path is text");
    };
    let Datum::Text(there) = &resolved.values["there"] else {
        panic!("a path is text");
    };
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
    // §15.7 (a fixed environment); technique: state (a variable this process
    // holds, the locale the build fixes); oracle: `printenv`'s exit status
    // and output.
    //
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
        &declared(
            "\
variables:
  - name: inherited
    command: [/usr/bin/printenv, HOME]
",
        ),
        &directory,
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
  - name: locale
    command: [/usr/bin/printenv, LC_ALL]
",
        &directory,
    );
    assert_eq!(locale.values["locale"], text("C.UTF-8"));
}

#[test]
fn a_command_that_would_ask_a_question_reads_end_of_file() {
    // §15.7 (nothing interactive); technique: error guessing (a program that
    // reads standard input); oracle: the empty value it printed.
    //
    // A build that stops on a prompt hangs in somebody's pipeline at three in
    // the morning. Standard input is closed rather than inherited, so a program
    // that reads it gets nothing and finishes.
    let directory = beside("no-question");
    let resolved = resolve(
        "\
variables:
  - name: asked
    command: [/usr/bin/cat]
",
        &directory,
    );
    assert_eq!(resolved.values["asked"], text(""));
}

#[test]
fn a_command_that_fails_stops_the_build_and_says_what_it_said() {
    // §14b (a refusal before anything is built) and §6 (where); technique:
    // error guessing (a command that exits non-zero); oracle: the message's
    // place, command, standard error and consequence.
    let directory = beside("failing");
    let refused = variables::resolve(
        "gw.yaml",
        &declared(
            "\
variables:
  - name: broken
    command: [/bin/ls, /nowhere/at/all]
",
        ),
        &directory,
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
    // §15.7 (no PATH lookup); technique: error guessing (a program that does
    // not exist); oracle: the message naming it and the rule.
    let directory = beside("absent");
    let error = variables::resolve(
        "gw.yaml",
        &declared(
            "\
variables:
  - name: absent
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
fn a_directory_that_is_not_one_is_said_rather_than_the_program() {
    // §6 (the part that failed); technique: error guessing (a working
    // directory that is not there); oracle: the place of `working_directory`
    // and the words for it.
    //
    // And pointed at where the directory is written, not where the program is:
    // the program is fine.
    let directory = beside("nowhere");
    let error = variables::resolve(
        "gw.yaml",
        &declared(
            "\
variables:
  - name: here
    command: [/usr/bin/true]
    working_directory: ./nowhere
",
        ),
        &directory,
    )
    .expect_err("nowhere to run");
    let said = error.to_string();
    assert!(said.starts_with("gw.yaml:4:24: "), "{said}");
    assert!(said.contains("which is not a directory"), "{said}");
}

#[test]
fn a_file_that_is_a_pipe_or_a_device_is_refused_rather_than_read_from() {
    // A value is a regular file's contents; technique: partition (a named
    // pipe, a device); oracle: the refusal at `file`.
    //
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
            &declared(&format!("variables:\n  - name: v\n    file: {path}\n")),
            &directory,
        )
        .expect_err("not a file");
        let said = error.to_string();
        assert!(said.starts_with(&format!("gw.yaml:3:{column}: ")), "{said}");
        assert!(said.contains("not a file"), "{said}");
    }
}

/// Boundary: a value a byte past the 16 MiB a value holds, from a file and
/// from commands -- two that print without end, one that ends a little past
/// it. Oracle: the variables' contract, a value past the bound is refused
/// where it came from, and a command printing past it is stopped rather
/// than waited for. That it was stopped is held by its cause (§5d rule 45),
/// never by how soon: `yes` never ends, so a refusal for printing too much
/// is said only of one that was stopped -- one left to run would be said
/// slow, at its patience, or never answered.
#[test]
fn a_value_larger_than_any_a_configuration_holds_is_refused_where_it_came_from() {
    // The 16 MiB bound on a value; technique: boundary (one byte past it, and
    // without end) over a file and commands; oracle: the refusal at its
    // source, within a minute.
    //
    // A file a byte past the bound, and a command that prints without end:
    // neither is held until the memory runs out, and the command is stopped
    // rather than waited for.
    let directory = beside("too-much");
    std::fs::File::create(directory.join("large"))
        .and_then(|file| file.set_len((16 << 20) + 1))
        .expect("a large file");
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
            &declared(&format!("variables:\n  - name: v\n    {source}\n")),
            &directory,
        )
        .expect_err("more than a value");
        let said = error.to_string();
        assert!(said.starts_with(at), "{said}");
        assert!(said.contains("more than 16 MiB"), "{said}");
    }
}

#[test]
fn a_value_of_exactly_the_bound_is_a_value() {
    // The 16 MiB bound on a value; technique: boundary (exactly the bound)
    // over a file and a command; oracle: the length of the value held.
    let directory = beside("the-bound");
    std::fs::File::create(directory.join("bound"))
        .and_then(|file| file.set_len(16 << 20))
        .expect("a file of the bound");
    for source in [
        "file: ./bound",
        "command: [/usr/bin/head, -c, '16777216', /dev/zero]",
    ] {
        let resolved = resolve(
            &format!("variables:\n  - name: v\n    {source}\n"),
            &directory,
        );
        let Datum::Text(held) = &resolved.values["v"] else {
            panic!("{source}: {:?}", resolved.how);
        };
        assert_eq!(held.len(), 16 << 20, "{source}");
    }
}

#[test]
fn a_file_that_cannot_be_read_names_the_file_and_the_variable() {
    // §6; technique: error guessing (a file that is not there); oracle: the
    // place of `file`, the variable and the path in the message.
    let directory = beside("unreadable");
    let error = variables::resolve(
        "gw.yaml",
        &declared(
            "\
variables:
  - name: missing
    file: VERSION
",
        ),
        &directory,
    )
    .expect_err("there is no such file");
    let said = error.to_string();
    assert!(said.starts_with("gw.yaml:3:11: "), "at the path: {said}");
    assert!(said.contains("missing"), "{said}");
    assert!(said.contains("VERSION"), "{said}");
}

#[test]
fn output_with_several_lines_is_one_text_value() {
    // Q-069 (a value with line breaks is a value); technique: partition
    // (several lines, one line); oracle: the value, and the log's line for it.
    let directory = beside("several-lines");
    std::fs::write(directory.join("HOSTS"), "alpha\nbeta\ngamma\n").expect("a file");
    let resolved = resolve(
        "\
variables:
  - name: hosts
    file: HOSTS
",
        &directory,
    );
    assert_eq!(resolved.values["hosts"], text("alpha\nbeta\ngamma"));
    assert_eq!(
        resolved.how[0].value, "3 lines of text",
        "and the log says so briefly"
    );
    // One line is said as it is.
    std::fs::write(directory.join("HOST"), "alpha\n").expect("a file");
    let one = resolve("variables:\n  - name: host\n    file: HOST\n", &directory);
    assert_eq!(one.how[0].value, "alpha");
}

#[test]
fn a_number_is_detected_only_where_it_would_print_the_same() {
    // `detected`'s canonical form; technique: partition (whole, negative,
    // decimal) against error guessing (padded, signed, a version, a trailing
    // zero); oracle: the kind of each value.
    //
    // A command prints text. Text that is written the way a number prints
    // becomes one -- and nothing else does, so that `${value}` inside text
    // always puts in exactly what the command said: `0123` would print as
    // 123, so it stays text.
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
  - { name: whole, file: WHOLE }
  - { name: negative, file: NEGATIVE }
  - { name: decimal, file: DECIMAL }
  - { name: padded, file: PADDED }
  - { name: signed, file: SIGNED }
  - { name: version, file: VERSION }
  - { name: trailing, file: TRAILING }
",
        &directory,
    );
    assert_eq!(resolved.values["whole"], Datum::Number(16));
    assert_eq!(resolved.values["negative"], Datum::Number(-3));
    assert_eq!(resolved.values["decimal"], Datum::Decimal(1.5));
    for kept_as_text in ["padded", "signed", "version", "trailing"] {
        assert!(
            matches!(resolved.values[kept_as_text], Datum::Text(_)),
            "{kept_as_text} would not print the same as a number"
        );
    }
}

#[test]
fn a_small_decimal_is_put_into_text_and_logged_as_the_command_printed_it() {
    // `detected`'s promise and decision 0282 T2: text put around a decimal
    // holds the digits that were printed. Technique: boundary (a decimal
    // whose shortest form has an exponent, `1e-5`); oracle: the log's value
    // and the description, each `0.00001`.
    let directory = beside("small");
    std::fs::write(directory.join("SMALL"), "0.00001\n").expect("a file");
    let source = "\
variables:
  - name: small
    file: SMALL
description: \"v${small}\"
";
    let resolved = resolve(source, &directory);
    assert_eq!(resolved.values["small"], Datum::Decimal(0.00001));
    assert_eq!(resolved.how[0].value, "0.00001");
    let file = machine_read_with(source, &resolved.values);
    assert_eq!(
        file.description.as_ref().map(|d| d.value.as_str()),
        Some("v0.00001")
    );
}

#[test]
fn the_values_resolved_are_the_ones_the_machine_s_file_is_read_with() {
    // Decision 0282 T2 (a value inside text, and a list as the whole of a
    // value); technique: partition (spliced, whole); oracle: the machine's
    // file as read -- its description, its packages and the names it used.
    let directory = beside("substituted");
    let source = "\
variables:
  - name: who
    value: the one in the cupboard
  - name: tools
    value: [curl, jq]
description: \"gw, ${who}\"
packages: ${tools}
";
    let resolved = resolve(source, &directory);
    let file = machine_read_with(source, &resolved.values);
    assert_eq!(
        file.description.as_ref().map(|d| d.value.as_str()),
        Some("gw, the one in the cupboard")
    );
    let packages: Vec<&str> = file
        .packages
        .iter()
        .map(|package| package.value.as_str())
        .collect();
    assert_eq!(packages, ["curl", "jq"]);
    assert_eq!(
        file.used,
        BTreeSet::from(["tools".to_owned(), "who".to_owned()])
    );
}

#[test]
fn what_a_command_or_a_file_gives_is_data_never_substituted_again() {
    // Decision 0282 T3; technique: error guessing over the three ways a
    // value comes from outside the file -- a command's output, a file's
    // text, and a file's text read as YAML -- each holding a `${` of a name
    // nobody declares, a Jinja expression and a Jinja statement; oracle: the
    // description is that text, as it was given, and nothing but the
    // variable itself is used. Substituted again, the `${x}` would be
    // refused as a variable no file declares.
    let directory = beside("data");
    let given = "${x} {{ x }} {% if %}";
    std::fs::write(directory.join("given.txt"), given).expect("written");
    std::fs::write(
        directory.join("given.yaml"),
        format!("{}\n", serde_json::to_string(given).expect("text")),
    )
    .expect("written");
    for (way, declaration) in [
        (
            "command",
            "command: [/bin/echo, \"$${x} {{ x }} {% if %}\"]",
        ),
        ("file", "file: given.txt"),
        ("file read as YAML", "file: given.yaml\n    parse: yaml"),
    ] {
        let source = format!(
            "variables:\n  - name: given\n    {declaration}\ndescription: \"${{given}}\"\n"
        );
        let resolved = resolve(&source, &directory);
        assert_eq!(resolved.values["given"], text(given), "{way}");
        let file = machine_read_with(&source, &resolved.values);
        assert_eq!(
            file.description.as_ref().map(|d| d.value.as_str()),
            Some(given),
            "{way}"
        );
        assert_eq!(file.used, BTreeSet::from(["given".to_owned()]), "{way}");
    }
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

    fn legacy(&self) -> Option<&dyn atomos_modulekit::module::Legacy> {
        Some(self)
    }
}

impl atomos_modulekit::module::Legacy for Says {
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
    // §13/§14b; technique: state (one value, another, the same again);
    // oracle: the key of the step the description feeds.
    //
    // The reason resolution is a phase rather than a convenience: the
    // variables are part of what the configuration *is*, so a changed value
    // reaches the cache key of everything derived from it without the cache
    // knowing that variables exist.
    let directory = beside("keys");
    let of = |value: &str| {
        let source = format!(
            "\
target: installation
keyboard: us
locale: C.UTF-8
sleep: allowed
variables:
  - name: who
    value: {value}
description: \"${{who}}\"
"
        );
        let resolved = resolve(&source, &directory);
        let alone = project::lone("gw").expect("the project of one machine");
        let file = machine_read_with(&source, &resolved.values);
        let config = project::assemble_every(
            &alone,
            project::FILE,
            vec![(&alone.machines[0], "gw.atomos.yaml".to_owned(), file)],
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .remove(0)
        .2;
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
fn a_variable_that_the_check_step_would_have_refused_is_refused_here_too() {
    // Exactly one source (rule S3), held again at resolution; technique:
    // error guessing (no source, an empty command, each set after the check);
    // oracle: the refusal naming the variable at its entry.
    //
    // The check step makes exactly one source present, so neither of these can
    // reach a build through the command line. They can reach this function
    // through a caller that skipped the check, and a guess there would be a
    // value nobody wrote -- so both are refusals.
    let directory = beside("unchecked");
    let mut sourceless = declared("variables:\n  - name: nothing\n    value: 1\n");
    for variable in &mut sourceless {
        variable.value.value = None;
    }
    let error = variables::resolve("gw.yaml", &sourceless, &directory)
        .expect_err("a variable with no source");
    assert!(
        error.to_string().contains("nothing"),
        "{}",
        atomos_error::said(&error)
    );
    // Where the variable is, since it has no part of its own that failed.
    assert!(
        error.to_string().starts_with("gw.yaml:2:"),
        "{}",
        atomos_error::said(&error)
    );

    let mut empty = declared("variables:\n  - name: empty\n    command: [/usr/bin/true]\n");
    for variable in &mut empty {
        variable.value.command = Some(Vec::new());
    }
    let error = variables::resolve("gw.yaml", &empty, &directory)
        .expect_err("a command with no program in it");
    assert!(
        error.to_string().contains("empty"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn output_that_is_not_text_is_refused_as_such() {
    // A value is text; technique: error guessing (a byte that is not UTF-8);
    // oracle: the refusal naming the variable and why.
    //
    // A value goes into a YAML file and from there into an image. Bytes that are
    // not text would be a value nobody can read in a file everybody reads.
    let directory = beside("not-text");
    let error = variables::resolve(
        "gw.yaml",
        &declared(
            "\
variables:
  - name: bytes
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

#[test]
fn every_kind_of_literal_is_a_value_and_a_line_of_the_log() {
    // Q-069 (any value YAML holds but a null); technique: partition (a
    // truth, a decimal, a table, a list of tables); oracle: each value, and
    // the log's line for it in the order declared.
    let directory = beside("literals");
    let resolved = resolve(
        "\
variables:
  - name: enabled
    value: true
  - name: ratio
    value: 0.5
  - name: owner
    value: { name: ada, uid: 1000 }
  - name: admins
    value:
      - { name: ada }
      - { name: grace }
",
        &directory,
    );
    let named = |name: &str| Datum::Table(BTreeMap::from([("name".to_owned(), text(name))]));
    assert_eq!(resolved.values["enabled"], Datum::Truth(true));
    assert_eq!(resolved.values["ratio"], Datum::Decimal(0.5));
    assert_eq!(
        resolved.values["owner"],
        Datum::Table(BTreeMap::from([
            ("name".to_owned(), text("ada")),
            ("uid".to_owned(), Datum::Number(1000)),
        ]))
    );
    assert_eq!(
        resolved.values["admins"],
        Datum::List(vec![named("ada"), named("grace")])
    );

    let logged: Vec<(&str, &str)> = resolved
        .how
        .iter()
        .map(|filled| (filled.name.as_str(), filled.value.as_str()))
        .collect();
    assert_eq!(
        logged,
        [
            ("enabled", "true"),
            ("ratio", "0.5"),
            ("owner", "a table of name, uid"),
            ("admins", "a list of 2"),
        ]
    );
}

#[test]
fn structured_output_becomes_a_table_or_a_list() {
    // Q-073 (`parse: yaml` reads YAML and JSON); technique: partition (a
    // command's JSON table, a file's YAML list); oracle: each value with its
    // kinds, and the log's line for it.
    //
    // Machine-readable output is a value, not a string to cut up by hand.
    let directory = beside("structured");
    std::fs::write(directory.join("hosts.yaml"), "- alpha\n- beta\n").expect("a file");
    let resolved = resolve(
        "\
variables:
  - name: release
    command: [/bin/echo, '{\"version\": \"1.2\", \"tags\": [\"stable\", \"lts\"], \"build\": 7}']
    parse: yaml
  - name: hosts
    file: hosts.yaml
    parse: yaml
",
        &directory,
    );
    // The version is text in what the command printed, and stays text.
    assert_eq!(
        resolved.values["release"],
        Datum::Table(BTreeMap::from([
            ("build".to_owned(), Datum::Number(7)),
            (
                "tags".to_owned(),
                Datum::List(vec![text("stable"), text("lts")])
            ),
            ("version".to_owned(), text("1.2")),
        ]))
    );
    assert_eq!(
        resolved.values["hosts"],
        Datum::List(vec![text("alpha"), text("beta")])
    );
    let logged: Vec<&str> = resolved.how.iter().map(|f| f.value.as_str()).collect();
    assert_eq!(logged, ["a table of build, tags, version", "a list of 2"]);
}

#[test]
fn output_that_is_not_what_it_was_said_to_be_is_refused_at_the_variable() {
    // Q-073 and §6; technique: error guessing (output cut off, no output, a
    // null inside it); oracle: the refusal at `parse`, naming the command and
    // what the output was.
    //
    // A broken answer is an error where it happened, naming what gave it --
    // not a mystery three files later.
    let directory = beside("unparsable");
    for printed in ["{\"broken\":", ""] {
        let source = format!(
            "variables:\n  - name: info\n    command: [/usr/bin/printf, '{printed}']\n    parse: yaml\n"
        );
        let error = variables::resolve("gw.yaml", &declared(&source), &directory)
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
        &declared(
            "variables:\n  - name: info\n    command: [/usr/bin/printf, '[1, ~]']\n    parse: yaml\n",
        ),
        &directory,
    )
    .expect_err("a null is no value");
    let said = error.to_string();
    assert!(said.contains("a null"), "{said}");
    assert!(!said.contains("Datum"), "{said}");
}
