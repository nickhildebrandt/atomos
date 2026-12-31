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
use atomos_engine::variables::{self, Had, Resolved};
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

/// What a build hands a resolution: the grant to run each command
/// (R139-7). These are the engine's tests of a build's resolution.
#[expect(
    clippy::disallowed_methods,
    reason = "the engine's own tests of a build's resolution, which runs what the build's grant lets it"
)]
fn the_build_s_grant() -> variables::Commands {
    variables::Commands::Run(variables::Granted::to_the_build())
}

fn resolve(source: &str, beside: &Path) -> Resolved {
    variables::resolve(
        "gw.yaml",
        &declared(source),
        beside,
        None,
        the_build_s_grant(),
    )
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
        None,
        the_build_s_grant(),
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
        None,
        the_build_s_grant(),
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
        None,
        the_build_s_grant(),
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
        None,
        the_build_s_grant(),
    )
    .expect_err("nowhere to run");
    let said = error.to_string();
    assert!(said.starts_with("gw.yaml:4:24: "), "{said}");
    assert!(said.contains("which is not a directory"), "{said}");
}

#[test]
fn a_file_that_is_a_pipe_is_refused_rather_than_read_from() {
    // A value is a regular file's contents; technique: partition (a named
    // pipe; a device is no file a project holds, and the system's, by a
    // link, is refused as leading out, in
    // a_file_whose_link_leads_out_of_the_project_is_refused_and_one_that_stays_is_read);
    // oracle: the refusal at `file`.
    //
    // A named pipe opened for reading waits for a writer that never comes:
    // it is no value.
    let directory = beside("not-a-file");
    atomos_syscall::fs::mknodat(
        atomos_syscall::fs::CWD,
        directory.join("pipe"),
        atomos_syscall::fs::FileType::Fifo,
        atomos_syscall::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .expect("a named pipe");
    let error = variables::resolve(
        "gw.yaml",
        &declared("variables:\n  - name: v\n    file: ./pipe\n"),
        &directory,
        None,
        the_build_s_grant(),
    )
    .expect_err("not a file");
    let said = error.to_string();
    assert!(said.starts_with("gw.yaml:3:11: "), "{said}");
    assert!(said.contains("not a file"), "{said}");
}

/// Verifies: REQ-RESOURCE-84.
#[test]
fn a_file_whose_link_leads_out_of_the_project_is_refused_and_one_that_stays_is_read() {
    // D-20261224-1424-2 and R68-10: a variable's file is the project's,
    // judged where its links lead; technique: partition (a link out to a
    // file, a link out to a device, a link out on the way, a link naming
    // an absolute path back into the project, a link inside); oracle: the
    // refusal at `file` naming the build machine, and the value of the one
    // that stays -- the one rule every reader of a project's file holds
    // (`atomos_config::inputs::inside`).
    let directory = beside("link-out");
    let elsewhere = beside("link-out-elsewhere");
    std::fs::write(elsewhere.join("VERSION"), "9.9.9\n").expect("a file outside");
    std::fs::write(directory.join("REAL"), "1.2.3\n").expect("a file inside");
    std::os::unix::fs::symlink(elsewhere.join("VERSION"), directory.join("out"))
        .expect("a link out");
    std::os::unix::fs::symlink("/dev/zero", directory.join("zero")).expect("a link out");
    std::os::unix::fs::symlink(&*elsewhere, directory.join("away")).expect("a link out");
    std::os::unix::fs::symlink("REAL", directory.join("in")).expect("a link inside");
    std::os::unix::fs::symlink(directory.join("REAL"), directory.join("inward"))
        .expect("an absolute link inside");
    for path in ["out", "./zero", "away/VERSION", "inward"] {
        let error = variables::resolve(
            "gw.yaml",
            &declared(&format!("variables:\n  - name: v\n    file: {path}\n")),
            &directory,
            None,
            the_build_s_grant(),
        )
        .expect_err("no file of the project");
        let said = error.to_string();
        assert!(said.starts_with("gw.yaml:3:11: "), "{said}");
        assert!(
            said.contains("leads out of the project") && said.contains("build machine"),
            "{said}"
        );
    }
    let resolved = resolve("variables:\n  - name: v\n    file: in\n", &directory);
    assert_eq!(resolved.values["v"], text("1.2.3"));
    // A configuration's directory that is not there has no file to read.
    let error = variables::resolve(
        "gw.yaml",
        &declared("variables:\n  - name: v\n    file: in\n"),
        &directory.join("gone"),
        None,
        the_build_s_grant(),
    )
    .expect_err("no directory");
    let said = atomos_error::said(&error);
    assert!(said.contains("cannot be read"), "{said}");
}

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
            &declared(&format!("variables:\n  - name: v\n    {source}\n")),
            &directory,
            None,
            the_build_s_grant(),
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
        None,
        the_build_s_grant(),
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
    // (several lines); oracle: the value, whole, and the log's line for it,
    // which says where it came from and no value (REQ-BUILD-717).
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
    assert_eq!(resolved.how[0].said(), "read from the file HOSTS");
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
fn a_small_decimal_is_put_into_text_and_recorded_as_the_command_printed_it() {
    // `detected`'s promise and decision 0282 T2: text put around a decimal
    // holds the digits that were printed. Technique: boundary (a decimal
    // whose shortest form has an exponent, `1e-5`); oracle: the description,
    // `v0.00001`, and the value a record writes, read back as itself.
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
    assert_eq!(
        variables::recalled(&variables::recorded(&resolved.how[0].value)),
        Some(Datum::Decimal(0.00001))
    );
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
        format!("{}\n", atomos_json::to_string(given).expect("text")),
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
            atomos_modulekit::registry::Derived::new([1; 32], false)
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
    let error = variables::resolve(
        "gw.yaml",
        &sourceless,
        &directory,
        None,
        the_build_s_grant(),
    )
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
    let error = variables::resolve("gw.yaml", &empty, &directory, None, the_build_s_grant())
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
        None,
        the_build_s_grant(),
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
    // the log's line for it in the order declared -- a literal, and no value
    // (REQ-BUILD-717).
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
    let logged: Vec<(&str, String)> = resolved
        .how
        .iter()
        .map(|filled| (filled.name.as_str(), filled.said()))
        .collect();
    let literal = || "a literal".to_owned();
    assert_eq!(
        logged,
        [
            ("enabled", literal()),
            ("ratio", literal()),
            ("owner", literal()),
            ("admins", literal()),
        ]
    );
}

#[test]
fn structured_output_becomes_a_table_or_a_list() {
    // Q-073 (`parse: yaml` reads YAML and JSON); technique: partition (a
    // command's JSON table, a file's YAML list); oracle: each value with its
    // kinds, and the log's line for it, which says where it came from.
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
    let logged: Vec<String> = resolved.how.iter().map(variables::Filled::said).collect();
    assert_eq!(
        logged,
        [
            "printed by /bin/echo {\"version\": \"1.2\", \"tags\": [\"stable\", \"lts\"], \"build\": 7}",
            "read from the file hosts.yaml",
        ]
    );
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
        let error = variables::resolve(
            "gw.yaml",
            &declared(&source),
            &directory,
            None,
            the_build_s_grant(),
        )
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
        None,
        the_build_s_grant(),
    )
    .expect_err("a null is no value");
    let said = error.to_string();
    assert!(said.contains("a null"), "{said}");
    assert!(!said.contains("Datum"), "{said}");
}

/// A variable of `gw.yaml` a literal or a command fills, as a record
/// names it.
fn recorded(
    name: &str,
    from: &str,
    value: atomos_json::Value,
) -> atomos_engine::manifest::Variable {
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
        sha256: Some(atomos_hexadecimal::encode(
            atomos_cryptography::digest::content(bytes),
        )),
        ..recorded(name, from, atomos_json::Value::Null)
    }
}

/// The variables of a literal, a file and a command that cannot run: what
/// a build from a record resolves without running anything.
const NOTHING_TO_RUN: &str = "\
variables:
  - name: revision
    command: [/usr/bin/atomos-no-such-program, rev-parse, HEAD]
  - name: release
    file: VERSION
    parse: yaml
  - name: site
    value: berlin
";

/// The file `release` reads in [`NOTHING_TO_RUN`].
const VERSION: &str = "{major: 2, ratio: 1.5, names: [a, b], stable: true}\n";

/// Verifies: REQ-BUILD-708, REQ-BUILD-717. Technique: equivalence
/// partitioning over a variable's origin -- a literal, a file, a command
/// -- in a build from a record, and over the file -- as recorded,
/// changed, changed into text its `parse` refuses, gone. Oracle: Q-328 ("a second build uses that list alone")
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
            atomos_json::json!("0123abc"),
        ),
        recorded_file("release", "the file VERSION", VERSION.as_bytes()),
        recorded("site", "a literal", atomos_json::json!("hamburg")),
    ];
    let resolve = |record: &[atomos_engine::manifest::Variable]| {
        variables::resolve(
            "gw.yaml",
            &declared(NOTHING_TO_RUN),
            &directory,
            Some(variables::Taking::Whole(record)),
            the_build_s_grant(),
        )
    };
    let resolved =
        resolve(&record).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(resolved.values["revision"], text("0123abc"));
    assert_eq!(
        resolved.values["release"],
        Datum::Table(BTreeMap::from([
            ("major".to_owned(), Datum::Number(2)),
            ("names".to_owned(), Datum::List(vec![text("a"), text("b")])),
            ("ratio".to_owned(), Datum::Decimal(1.5)),
            ("stable".to_owned(), Datum::Truth(true)),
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
    // In the order they are declared.
    assert_eq!(
        how,
        [
            (
                "revision",
                "/usr/bin/atomos-no-such-program rev-parse HEAD",
                Had::Taken
            ),
            ("release", "the file VERSION", Had::Held),
            ("site", "a literal", Had::Written),
        ]
    );
    // Another file than the record's build read: refused at `file:`,
    // naming both digests.
    let changed = "{major: 3}\n";
    std::fs::write(directory.join("VERSION"), changed).expect("the file changed");
    let sha256 = |bytes: &str| {
        atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes.as_bytes()))
    };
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
    // Changed into text that does not parse: held to the record's digest
    // before it is parsed, so refused as another file, naming both -- not
    // as YAML that does not read.
    let broken = "{major: [\n";
    std::fs::write(directory.join("VERSION"), broken).expect("the file broken");
    assert_eq!(
        resolve(&record).expect_err("another file").to_string(),
        format!(
            "gw.yaml:5:11: the variable \"release\" reads the file VERSION, whose SHA-256 is {} \
             now, and the record's build read one of {}: a build from a record takes its inputs \
             as they were recorded (Q-328)",
            sha256(broken),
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
        *variables::resolve(
            "gw.yaml",
            &declared(NOTHING_TO_RUN),
            &directory,
            None,
            the_build_s_grant()
        )
        .expect_err("run")
        .error,
        variables::Error::Unstartable { .. }
    ));
}

/// Verifies: REQ-CONFIG-724. Technique: equivalence partitioning over a
/// variable's origin -- a literal, a file, a command that cannot run -- in
/// a raise's reading, which takes the record's commands alone; and over the
/// file, as recorded and changed since. Oracle: D-20261230-0800 -- a
/// command's value is the record's and runs nothing; a file is read as it
/// is now, never held to the record's digest; and a command the record
/// names otherwise is refused as for a build from a record.
#[test]
fn a_raise_takes_a_command_s_value_from_the_record_and_reads_a_file_as_it_is() {
    let directory = beside("a-raise-from-a-record");
    let changed = "{major: 3}\n";
    std::fs::write(directory.join("VERSION"), changed).expect("the file, changed since");
    let record = [
        recorded(
            "revision",
            "/usr/bin/atomos-no-such-program rev-parse HEAD",
            atomos_json::json!("0123abc"),
        ),
        recorded_file("release", "the file VERSION", VERSION.as_bytes()),
        recorded("site", "a literal", atomos_json::json!("hamburg")),
    ];
    let resolve = |record: &[atomos_engine::manifest::Variable]| {
        variables::resolve(
            "gw.yaml",
            &declared(NOTHING_TO_RUN),
            &directory,
            Some(variables::Taking::Commands(record)),
            NOT_RUN,
        )
    };
    let resolved =
        resolve(&record).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(resolved.values["revision"], text("0123abc"));
    assert_eq!(
        resolved.values["release"],
        Datum::Table(BTreeMap::from([("major".to_owned(), Datum::Number(3))]))
    );
    assert_eq!(resolved.values["site"], text("berlin"));
    let had: Vec<Had> = resolved.how.iter().map(|filled| filled.had).collect();
    assert_eq!(had, [Had::Taken, Had::Read, Had::Written]);
    let elsewhere = [recorded(
        "revision",
        "/usr/bin/atomos-no-such-program describe",
        atomos_json::json!("v1"),
    )];
    assert!(matches!(
        *resolve(&elsewhere).expect_err("another command").error,
        variables::Error::Elsewhere { .. }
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
            &declared(
                "variables:\n  - name: revision\n    command: [/usr/bin/git, rev-parse, HEAD]\n",
            ),
            &directory,
            Some(variables::Taking::Whole(record)),
            the_build_s_grant(),
        )
        .expect_err("refused")
        .to_string()
    };
    assert_eq!(
        refused(&[]),
        "gw.yaml:2:5: the variable \"revision\" is declared now, and the record has none of that \
         name: a build from a record takes no input it does not name (Q-328)"
    );
    for (then, what) in [
        ("/usr/bin/git rev-parse HEAD~1", "another command"),
        ("the file REVISION", "a file"),
        ("a literal", "a literal"),
    ] {
        assert_eq!(
            refused(&[recorded("revision", then, atomos_json::json!("abc"))]),
            format!(
                "gw.yaml:3:15: the variable \"revision\" is filled from /usr/bin/git rev-parse \
                 HEAD now, and the record's from {then}: a build from a record takes its inputs \
                 as they were recorded (Q-328)"
            ),
            "{what}"
        );
    }
    for written in [
        atomos_json::Value::Null,
        atomos_json::json!([1, null]),
        atomos_json::json!({"a": null}),
        atomos_json::json!(u64::MAX),
    ] {
        assert_eq!(
            refused(&[recorded(
                "revision",
                "/usr/bin/git rev-parse HEAD",
                written.clone()
            )]),
            "gw.yaml:2:5: the variable \"revision\" has no value in the record that a variable \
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
        let error = variables::resolve(
            "gw.yaml",
            &declared(source),
            &directory,
            record.map(variables::Taking::Whole),
            the_build_s_grant(),
        )
        .expect_err("refused");
        assert!(
            matches!(*error.error, variables::Error::Keyed { .. }),
            "{source}"
        );
        error.to_string()
    };
    let literal = format!(
        "variables:\n  - name: tls\n    value: {}\n",
        atomos_json::to_string(&key).expect("JSON")
    );
    let said = refused(&literal, None);
    assert!(
        said.starts_with("gw.yaml:2:5: the variable \"tls\", from a literal, holds a private key"),
        "{said}"
    );
    assert!(
        said.contains("atomos vault set <entry>") && said.contains("`vault:<entry>`"),
        "{said}"
    );
    assert!(!said.contains("not-a-key"), "the key is not said: {said}");
    let command = format!(
        "variables:\n  - name: tls\n    command: [/usr/bin/cat, {}]\n",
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
        Some(&[recorded("tls", &from, atomos_json::json!(key))]),
    );
    // In a list or a table, the same.
    refused(
        &format!(
            "variables:\n  - name: tls\n    value: {{ keys: [{}] }}\n",
            atomos_json::to_string(&key).expect("JSON")
        ),
        None,
    );
    // A file is the project's source, and its record its digest: read.
    let file = "variables:\n  - name: tls\n    file: site.key\n";
    let resolved = variables::resolve(
        "gw.yaml",
        &declared(file),
        &directory,
        None,
        the_build_s_grant(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(resolved.values["tls"], text(key.trim_end()));
    let written = variables::written("gw.yaml", &resolved.how[0]);
    assert_eq!(
        written,
        Some(recorded_file("tls", "the file site.key", key.as_bytes()))
    );
}

/// Verifies: REQ-BUILD-717. Technique: equivalence partitioning over a
/// variable's origin -- a literal, a file, a command -- with a build from
/// a record and without. Oracle: REQ-BUILD-717 -- no
/// value of a variable goes into a log line; each is named, with where it
/// came from and how it was had.
#[test]
fn the_log_names_each_variable_and_where_it_came_from_and_never_its_value() {
    let heard = atomos_testkit::heard::listen();
    let directory = beside("logged");
    std::fs::write(directory.join("SECRET"), "file-value-qx7\n").expect("the file");
    let source = "\
variables:
  - name: logged-literal
    value: literal-value-qx7
  - name: logged-file
    file: SECRET
  - name: logged-command
    command: [/usr/bin/printf, '%s%s', command-, value-qx7]
";
    let resolved = variables::resolve(
        "gw.yaml",
        &declared(source),
        &directory,
        None,
        the_build_s_grant(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let record: Vec<_> = resolved
        .how
        .iter()
        .filter_map(|filled| variables::written("gw.yaml", filled))
        .collect();
    variables::resolve(
        "gw.yaml",
        &declared(source),
        &directory,
        Some(variables::Taking::Whole(&record)),
        the_build_s_grant(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // Every line said, whatever its message, and the variables resolved.
    let logged: Vec<String> = heard
        .heard()
        .into_iter()
        .map(|(_, line)| line)
        .filter(|line| line.contains("logged-"))
        .collect();
    let said_resolved = heard.of(&atomos_journal::message::build::VARIABLE_RESOLVED);
    let said = |start: &str| {
        said_resolved
            .iter()
            .filter(|line| line.starts_with(start))
            .count()
    };
    let printf = "/usr/bin/printf %s%s command- value-qx7";
    for (start, times) in [
        ("the variable logged-literal: a literal, in ".to_owned(), 2),
        (
            "the variable logged-file: read from the file SECRET, in ".to_owned(),
            1,
        ),
        (
            "the variable logged-file: read from the file SECRET, held to the record's SHA-256, \
             in "
            .to_owned(),
            1,
        ),
        (
            format!("the variable logged-command: printed by {printf}, in "),
            1,
        ),
        (
            format!(
                "the variable logged-command: taken from the record, as {printf} printed it, in "
            ),
            1,
        ),
    ] {
        assert_eq!(said(&start), times, "{start}: {said_resolved:#?}");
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
            ("logged-literal", atomos_json::json!("literal-value-qx7")),
            ("logged-file", atomos_json::Value::Null),
            ("logged-command", atomos_json::json!("command-value-qx7")),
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
        ("a".to_owned(), Datum::Number(1)),
        ("b".to_owned(), Datum::List(vec![Datum::Truth(false)])),
    ]);
    for (value, written) in [
        (
            Datum::Text("office".to_owned()),
            atomos_json::json!("office"),
        ),
        (Datum::Number(-3), atomos_json::json!(-3)),
        (Datum::Decimal(2.5), atomos_json::json!(2.5)),
        (Datum::Decimal(2.0), atomos_json::json!(2.0)),
        (Datum::Truth(true), atomos_json::json!(true)),
        (
            Datum::List(vec![Datum::Number(1), Datum::Text("x".to_owned())]),
            atomos_json::json!([1, "x"]),
        ),
        (
            Datum::Table(table),
            atomos_json::json!({"a": 1, "b": [false]}),
        ),
    ] {
        assert_eq!(variables::recorded(&value), written, "{value:?}");
        let text = written.to_string();
        let read: atomos_json::Value = atomos_json::from_str(&text).expect("JSON");
        let back = variables::recalled(&read).expect("a value");
        assert_eq!(format!("{back:?}"), format!("{value:?}"), "{text}");
    }
}

/// A value a variable holds, of any kind and depth.
fn any_value() -> impl proptest::strategy::Strategy<Value = Datum> {
    use proptest::prelude::{Just, any, prop_oneof};
    use proptest::strategy::Strategy as _;
    let leaf = prop_oneof![
        any::<String>().prop_map(Datum::Text),
        any::<i64>().prop_map(Datum::Number),
        any::<f64>()
            .prop_filter("a decimal a variable holds is finite", |number| {
                number.is_finite()
            })
            .prop_map(Datum::Decimal),
        any::<bool>().prop_map(Datum::Truth),
        Just(Datum::List(Vec::new())),
    ];
    leaf.prop_recursive(3, 24, 4, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..4).prop_map(Datum::List),
            proptest::collection::btree_map(any::<String>(), inner, 0..4).prop_map(Datum::Table),
        ]
    })
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-BUILD-708. Technique: property. Oracle: the invariant
    /// that a record holds a value exactly -- written as the record writes
    /// it and read back through its JSON text, every value is itself, a
    /// whole number a whole number and a decimal a decimal of the same
    /// bits.
    #[test]
    fn a_value_written_into_a_record_reads_back_as_itself(value in any_value()) {
        let text = variables::recorded(&value).to_string();
        let read: atomos_json::Value = atomos_json::from_str(&text).expect("JSON");
        let back = variables::recalled(&read).expect("a value");
        let same = |one: &Datum, other: &Datum| format!("{one:?}") == format!("{other:?}");
        proptest::prop_assert!(same(&back, &value), "{back:?} and {value:?}");
    }
}

/// What a reading that builds no image hands a resolution: no command is
/// run, each standing in in the first form.
const NOT_RUN: variables::Commands = variables::Commands::NotRun(variables::StandIn::First);

/// Verifies: REQ-CONFIG-724. Technique: equivalence partitioning over a
/// variable's source -- a literal, a file, a command that would leave a
/// mark, a command whose program is not there -- resolved by a reading
/// that builds no image. Oracle: R139-7's rule -- no process starts: no
/// mark, no refusal of a program never started; a literal and a file are
/// what a build reads; a command's variable is its stand-in, said as a
/// command's value not run here with its program and arguments, its
/// declaration whole, and written into no record.
#[test]
fn a_reading_that_builds_no_image_starts_no_command_and_says_each_as_not_run() {
    let directory = beside("not-run");
    std::fs::write(directory.join("VERSION"), "2.4.1\n").expect("a file to read");
    let mark = directory.join("mark");
    let source = format!(
        "\
variables:
  - name: literal
    value: kept
  - name: version
    file: VERSION
  - name: marked
    command: [/usr/bin/touch, {}]
    working_directory: sub
    timeout: unlimited
    parse: yaml
  - name: absent
    command: [/usr/bin/atomos-no-such-program, --version]
",
        mark.display()
    );
    let resolved = variables::resolve("gw.yaml", &declared(&source), &directory, None, NOT_RUN)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(!mark.exists(), "the command was not started");
    assert_eq!(resolved.values["literal"], text("kept"));
    assert_eq!(resolved.values["version"], Datum::Text("2.4.1".to_owned()));
    for name in ["marked", "absent"] {
        assert_eq!(
            resolved.values[name],
            text(&variables::StandIn::First.of(name)),
            "{name} stands in"
        );
    }
    let how: BTreeMap<&str, &variables::Filled> = resolved
        .how
        .iter()
        .map(|filled| (filled.name.as_str(), filled))
        .collect();
    assert_eq!(
        [
            how["literal"].had,
            how["version"].had,
            how["marked"].had,
            how["absent"].had
        ],
        [Had::Written, Had::Read, Had::NotRun, Had::NotRun]
    );
    assert_eq!(
        how["marked"].said(),
        format!(
            "a command's value, not run here: /usr/bin/touch {}",
            mark.display()
        )
    );
    assert_eq!(
        how["marked"].declared.as_deref(),
        Some(
            format!(
                "/usr/bin/touch {}, in \"sub\", no time limit, read as YAML",
                mark.display()
            )
            .as_str()
        )
    );
    assert_eq!(
        how["absent"].declared.as_deref(),
        Some(
            "/usr/bin/atomos-no-such-program --version, in the file's directory, 60 s, read as text"
        )
    );
    assert_eq!(how["literal"].declared, None);
    assert_eq!(variables::written("gw.yaml", how["marked"]), None);
    assert!(variables::written("gw.yaml", how["literal"]).is_some());
}

/// Verifies: REQ-CONFIG-724. Technique: the two forms of a stand-in, of
/// one name. Oracle: their definition -- each names the variable and says
/// it is not run here, and they differ in their brackets alone, so that a
/// field reads either the same way and what a value feeds is what differs.
#[test]
fn the_two_stand_ins_name_the_variable_and_differ_in_their_brackets_alone() {
    let (first, second) = (
        variables::StandIn::First.of("release"),
        variables::StandIn::Second.of("release"),
    );
    assert_eq!(first, "<release: a command's value, not run here>");
    assert_eq!(second, "[release: a command's value, not run here]");
    assert_eq!(first.len(), second.len());
}

/// One variable a property declares: a literal, a file, or a command that
/// leaves its mark, by its number, where it runs.
#[derive(Debug, Clone)]
enum Declared {
    /// A literal of this value.
    Literal(Datum),
    /// A file of this text, read as it is.
    File(String),
    /// A command that makes a mark of its own.
    Command,
}

/// `value`, written where `like` is: a place in a file, as a variable
/// read from one has.
fn written_as<T>(value: T, like: &Spanned<Variable>) -> Spanned<T> {
    Spanned::new(value, like.defined)
}

/// `declared` as variables `v0`, `v1` and on: each file's text the file
/// `file-<n>` in `directory`, written here, and each command's mark the
/// file `mark-<n>` in its directory `marks`.
fn as_variables(declared: &[Declared], directory: &Path) -> Vec<Spanned<Variable>> {
    let placed = self::declared("variables:\n  - name: placed\n    value: 1\n");
    let like = &placed[0];
    std::fs::create_dir_all(directory.join("marks")).expect("the marks' directory");
    declared
        .iter()
        .enumerate()
        .map(|(index, declared)| {
            let (value, file, command) = match declared {
                Declared::Literal(datum) => (Some(written_as(datum.clone(), like)), None, None),
                Declared::File(text) => {
                    let named = format!("file-{index}");
                    std::fs::write(directory.join(&named), text).expect("the file's text");
                    (None, Some(written_as(named, like)), None)
                }
                Declared::Command => (
                    None,
                    None,
                    Some(vec![
                        written_as("/usr/bin/touch".to_owned(), like),
                        written_as(
                            directory
                                .join("marks")
                                .join(format!("mark-{index}"))
                                .display()
                                .to_string(),
                            like,
                        ),
                    ]),
                ),
            };
            written_as(
                Variable {
                    name: written_as(format!("v{index}"), like),
                    value,
                    file,
                    command,
                    working_directory: None,
                    timeout: None,
                    parse: None,
                },
                like,
            )
        })
        .collect()
}

/// Any list a property declares: literals of every kind, files and
/// commands mixed.
fn any_declared() -> impl proptest::strategy::Strategy<Value = Vec<Declared>> {
    use proptest::strategy::Strategy as _;
    proptest::collection::vec(
        proptest::prop_oneof![
            any_value().prop_map(Declared::Literal),
            proptest::prelude::any::<String>().prop_map(Declared::File),
            proptest::strategy::Just(Declared::Command),
        ],
        0..FIELDS.len(),
    )
}

/// The fields of a machine's file a property's variables feed, the n-th
/// variable the n-th: text, a choice of words and two kinds, so that a
/// value can be refused by each in its own way.
const FIELDS: [&str; 5] = ["description", "keyboard", "locale", "sleep", "target"];

/// A machine's file whose field `FIELDS[n]` is the variable `v<n>`, one
/// for each of `count`.
fn feeding(count: usize) -> String {
    FIELDS
        .iter()
        .take(count)
        .enumerate()
        .map(|(index, field)| format!("{field}: ${{v{index}}}\n"))
        .collect::<Vec<_>>()
        .concat()
}

/// What of `read` is refused, less what is refused at a place in
/// `standing`: each refusal left, as it is said.
fn refused_but_at(
    read: Result<project::ImageFile, atomos_config::error::Error>,
    standing: &[atomos_config::substitution::Standing],
) -> Option<String> {
    let (left, _) = read.err()?.parted(|file, at| {
        file == "gw.atomos.yaml" && standing.iter().any(|stands| stands.location == at)
    });
    left.map(|left| left.to_string())
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-CONFIG-724. Technique: property over generated lists
    /// of variables, literals of every kind, files and commands mixed, each
    /// feeding a field of a machine's file. Oracle: R139-7's invariant -- a
    /// reading without the build's grant starts no process, gives every
    /// literal and file the value a reading with it gives, and every
    /// command's variable its stand-in, not run; the reading with the grant
    /// runs each command once; and what the machine's file is refused,
    /// read with each, is the same refusals less exactly those at a place
    /// a value not run stands.
    #[test]
    fn a_reading_without_the_grant_starts_nothing_and_differs_from_a_build_s_in_commands_alone(
        declared in any_declared()
    ) {
        let directory = beside("property");
        let variables = as_variables(&declared, &directory);
        let not_run = variables::resolve("gw.yaml", &variables, &directory, None, NOT_RUN);
        let marks = || {
            std::fs::read_dir(directory.join("marks")).expect("listed").count()
        };
        proptest::prop_assert_eq!(marks(), 0, "nothing was started");
        let ran = variables::resolve("gw.yaml", &variables, &directory, None, the_build_s_grant());
        proptest::prop_assert_eq!(not_run.is_ok(), ran.is_ok());
        let (Ok(not_run), Ok(ran)) = (not_run, ran) else {
            return Ok(());
        };
        let commands = declared.iter().filter(|declared| matches!(declared, Declared::Command)).count();
        proptest::prop_assert_eq!(marks(), commands, "the build ran each");
        for ((declared, not_run), ran) in declared.iter().zip(&not_run.how).zip(&ran.how) {
            match declared {
                Declared::Literal(_) | Declared::File(_) => {
                    proptest::prop_assert_eq!(format!("{:?}", not_run.value), format!("{:?}", ran.value));
                    let had = if matches!(declared, Declared::File(_)) { Had::Read } else { Had::Written };
                    proptest::prop_assert_eq!(not_run.had, had);
                }
                Declared::Command => {
                    proptest::prop_assert_eq!(not_run.had, Had::NotRun);
                    proptest::prop_assert_eq!(&not_run.value, &text(&variables::StandIn::First.of(&not_run.name)));
                    proptest::prop_assert_eq!(ran.had, Had::Ran);
                }
            }
        }
        let source = feeding(declared.len());
        let not_run_names: BTreeSet<String> = not_run
            .how
            .iter()
            .filter(|filled| filled.had == Had::NotRun)
            .map(|filled| filled.name.clone())
            .collect();
        let standing = atomos_config::substitution::standing("gw.atomos.yaml", &source, &not_run_names)
            .expect("the file reads");
        proptest::prop_assert_eq!(standing.len(), not_run_names.len(), "each value not run stands once");
        let read = |values| project::image_with("gw.atomos.yaml", &source, &Scope { own: Some(values), project: None });
        proptest::prop_assert_eq!(
            refused_but_at(read(&not_run.values), &standing),
            refused_but_at(read(&ran.values), &standing)
        );
    }
}
