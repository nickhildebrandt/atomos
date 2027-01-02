// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/type.rs`; its names by atomos's rules,
//! the message catalogue's look-up cut, English only, its panic cut, its search
//! split by concern and tests added.
//!
//! The `type` builtin: how each name would be read as a command -- a
//! function, a builtin, an implicit `cd` or a program of `PATH`
//! (`doc_src/cmds/type.rst`).

use atomos_aosh_widestring::bytes2wcstring;

use super::prelude::*;
use crate::{
    builtins::Error,
    env::Environment as _,
    error_format, error_text,
    function::{self, FunctionProperties},
    highlight::highlight_and_colourise,
    parse_util::{apply_indents, compute_indents},
    path::{path_as_implicit_cd, path_get_path, path_get_paths},
};

/// What `type` was asked to do.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each field is one switch of the command line, set apart from the others"
)]
#[derive(Default)]
struct Options {
    all: bool,
    short_output: bool,
    no_functions: bool,
    get_type: bool,
    path: bool,
    force_path: bool,
    query: bool,
    colour: Colour,
}

/// Runs `type`: for each name, how it would be read as a command.
///
/// # Errors
///
/// 1 where no name is found; 2 for a refused option or more than one of
/// `--query`, `--path`, `--type` and `--force-path`.
pub fn r#type(parser: &mut Parser, streams: &mut IoStreams, argv: &mut [&wstr]) -> BuiltinResult {
    let (opts, optind) = match parse_options(parser, streams, argv)? {
        Parsed::Options(opts, optind) => (opts, optind),
        Parsed::Help => return Ok(SUCCESS),
    };

    let cmd = argv[0];
    let mut any_found = false;
    for arg in &argv[optind..] {
        match found(parser, streams, &opts, arg) {
            Found::Query => return Ok(SUCCESS),
            Found::Count(0) => {
                if !opts.query && !opts.path {
                    error_format!("Could not find '%s'", arg)
                        .cmd(cmd)
                        .finish(streams);
                }
            }
            Found::Count(_) => any_found = true,
        }
    }

    if any_found {
        Ok(SUCCESS)
    } else {
        Err(STATUS_CMD_ERROR)
    }
}

/// What the command line asked: the options and where the names begin, or
/// the help, already given.
enum Parsed {
    Options(Options, usize),
    Help,
}

/// Reads the options of `type`, refusing what it does not take.
fn parse_options(
    parser: &mut Parser,
    streams: &mut IoStreams,
    argv: &mut [&wstr],
) -> Result<Parsed, ErrorCode> {
    let cmd = argv[0];
    let print_hints = false;
    let mut opts = Options::default();

    let shortopts: &wstr = L!("hasftpPq");
    let longopts: &[WOption] = &[
        wopt(L!("help"), ArgType::NoArgument, 'h'),
        wopt(L!("all"), ArgType::NoArgument, 'a'),
        wopt(L!("short"), ArgType::NoArgument, 's'),
        wopt(L!("no-functions"), ArgType::NoArgument, 'f'),
        wopt(L!("type"), ArgType::NoArgument, 't'),
        wopt(L!("path"), ArgType::NoArgument, 'p'),
        wopt(L!("force-path"), ArgType::NoArgument, 'P'),
        wopt(L!("query"), ArgType::NoArgument, 'q'),
        wopt(L!("quiet"), ArgType::NoArgument, 'q'),
        wopt(L!("color"), ArgType::RequiredArgument, COLOUR_OPTION_CHAR),
    ];

    let mut w = WGetopter::new(shortopts, longopts, argv);
    while let Some(c) = w.next_opt() {
        match (c, w.woptarg) {
            ('a', _) => opts.all = true,
            ('s', _) => opts.short_output = true,
            ('f', _) => opts.no_functions = true,
            ('t', _) => opts.get_type = true,
            ('p', _) => opts.path = true,
            ('P', _) => opts.force_path = true,
            ('q', _) => opts.query = true,
            ('h', _) => {
                builtin_print_help(parser, streams, cmd);
                return Ok(Parsed::Help);
            }
            (COLOUR_OPTION_CHAR, Some(when)) => {
                opts.colour = Colour::read(streams, cmd, when)?;
            }
            (':', _) => {
                builtin_missing_argument(
                    parser,
                    streams,
                    cmd,
                    None,
                    argv[w.wopt_index - 1],
                    print_hints,
                );
                return Err(STATUS_INVALID_ARGS);
            }
            (';', _) => {
                builtin_unexpected_argument(
                    parser,
                    streams,
                    cmd,
                    argv[w.wopt_index - 1],
                    print_hints,
                );
                return Err(STATUS_INVALID_ARGS);
            }
            // The reader answers every other option with '?', and gives
            // `--color` its argument whenever it answers with it.
            _ => {
                builtin_unknown_option(parser, streams, cmd, argv[w.wopt_index - 1], print_hints);
                return Err(STATUS_INVALID_ARGS);
            }
        }
    }

    let exclusive = [opts.query, opts.path, opts.get_type, opts.force_path];
    if exclusive.into_iter().filter(|&set| set).count() > 1 {
        error_text!(Error::INVALID_OPT_COMBO)
            .cmd(cmd)
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }
    Ok(Parsed::Options(opts, w.wopt_index))
}

/// What was found of one name: how many readings were reported, or, for
/// `--query`, that one exists.
enum Found {
    Count(usize),
    Query,
}

/// Reports how `name` would be read as a command: as a function, a
/// builtin, an implicit `cd` and a program, in that order, stopping at the
/// first unless `--all` asks for every one.
fn found(parser: &mut Parser, streams: &mut IoStreams, opts: &Options, name: &wstr) -> Found {
    let mut count = 0;
    if !opts.force_path
        && !opts.no_functions
        && let Some(props) = function::get_props_autoload(name, parser)
    {
        if opts.query {
            return Found::Query;
        }
        report_function(parser, streams, opts, name, &props);
        count += 1;
        if !opts.all {
            return Found::Count(count);
        }
    }

    if !opts.force_path && builtin_exists(name) {
        if opts.query {
            return Found::Query;
        }
        if opts.get_type {
            streams.out.appendln(L!("builtin"));
        } else {
            streams.out.appendln(&sprintf!("%s is a builtin", name));
        }
        count += 1;
        if !opts.all {
            return Found::Count(count);
        }
    }

    if !opts.force_path
        && path_as_implicit_cd(name, &parser.vars().get_pwd_slash(), parser.vars()).is_some()
    {
        if opts.query {
            return Found::Query;
        }
        if opts.get_type {
            streams.out.appendln(L!("implicit-cd"));
        } else {
            streams
                .out
                .appendln(&sprintf!("%s is an implicit cd command", name));
        }
        count += 1;
        if !opts.all {
            return Found::Count(count);
        }
    }

    let paths = if opts.all {
        path_get_paths(name, parser.vars())
    } else {
        path_get_path(name, parser.vars()).into_iter().collect()
    };
    for path in &paths {
        if opts.query {
            return Found::Query;
        }
        count += 1;
        if opts.get_type {
            // A name that is a program is a file, however many there are.
            streams.out.appendln(L!("file"));
            break;
        } else if opts.path || opts.force_path {
            streams.out.appendln(path);
        } else {
            streams.out.appendln(&sprintf!("%s is %s", name, path));
        }
    }
    Found::Count(count)
}

/// Reports the function `name`: its type, its file, a line of where it
/// was defined or its whole definition, as the options ask.
fn report_function(
    parser: &mut Parser,
    streams: &mut IoStreams,
    opts: &Options,
    name: &wstr,
    props: &FunctionProperties,
) {
    if opts.get_type {
        streams.out.appendln(L!("function"));
        return;
    }
    if opts.path {
        // A function defined interactively has no file: an empty line.
        streams
            .out
            .appendln(props.definition_file().unwrap_or(L!("")));
        return;
    }
    let comment = match props.definition_file() {
        None => L!("Defined interactively").to_owned(),
        Some(path) if path == "-" => L!("Defined via `source`").to_owned(),
        Some(path) => sprintf!("Defined in %s @ line %d", path, props.definition_lineno()),
    };
    if opts.short_output {
        streams
            .out
            .appendln(&sprintf!("%s is a function (%s)", name, comment));
        return;
    }
    streams
        .out
        .append(&sprintf!("%s is a function with definition\n", name));
    let mut definition = sprintf!("# %s\n%s", comment, props.annotated_definition(name));
    if props.definition_file().is_none() {
        definition = apply_indents(&definition, &compute_indents(&definition));
    }
    if opts.colour.enabled(streams) {
        streams.out.append(&bytes2wcstring(&highlight_and_colourise(
            &definition,
            &mut parser.context(),
        )));
    } else {
        streams.out.append(&definition);
    }
}

#[cfg(test)]
mod tests {
    use crate::builtins::tests::{Ran, Shell};

    /// A Shell whose `PATH` is two directories of the test's own, each
    /// holding a program `g3_typed`, and whose working directory holds a
    /// directory `g3_place/`. `PATH` is the Shell's local variable, since
    /// the global ones are the process's, and the working directory, the
    /// process's too, is changed back once the script has run, and the
    /// functions the scripts define are erased.
    fn typed(script: &str) -> (Ran, String, String) {
        // The Shell first: it holds the process's working directory against
        // every other test that changes it.
        let mut shell = Shell::new();
        let first = atomos_aosh_tempfile::new_dir().expect("a directory");
        let second = atomos_aosh_tempfile::new_dir().expect("a directory");
        for directory in [&first, &second] {
            // Written and made executable by a process of its own, never
            // through a descriptor of this one, which a fork on another
            // test's thread would hold open for writing (CONTRIBUTING §5d
            // rule 36; the Shell links no atomos_testkit).
            let path = directory.path().join("g3_typed");
            let written = std::process::Command::new("/bin/sh")
                .args([
                    "-c",
                    "printf '#!/bin/sh\\n' > \"$1\" && chmod 755 \"$1\"",
                    "sh",
                ])
                .arg(&path)
                .status()
                .expect("a shell to write the program");
            assert!(written.success(), "the program written: {written}");
        }
        std::fs::create_dir(first.path().join("g3_place")).expect("a directory");
        let first_path = first.path().to_str().expect("UTF-8").to_owned();
        let second_path = second.path().to_str().expect("UTF-8").to_owned();
        let before = std::env::current_dir().expect("the working directory");
        let before = before.to_str().expect("UTF-8");
        let ran = shell.ran(&format!(
            "functions -e g3_typed; set -lx PATH {first_path} {second_path}; cd {first_path}; {script}"
        ));
        let back = shell.ran(&format!(
            "cd '{before}'; functions -e g3_typed g3_kind g3_shown g3_filed g3_sourced g3_queried \
             __fish_print_help"
        ));
        assert_eq!(back.status, 0, "{}", back.errors);
        (ran, first_path, second_path)
    }

    mod readings {
        use super::typed;

        /// Verifies: REQ-SHELL-29. Technique: partition. Oracle: specification.
        #[test]
        fn a_builtin_a_program_and_an_implicit_cd_are_each_named() {
            let (ran, first, _) = typed("type fg g3_typed g3_place/");
            assert_eq!(
                ran.output,
                format!(
                    "fg is a builtin\ng3_typed is {first}/g3_typed\n\
                     g3_place/ is an implicit cd command\n"
                )
            );
            assert_eq!((ran.errors.as_str(), ran.status), ("", 0));
        }

        /// Verifies: REQ-SHELL-372. Technique: partition. Oracle: specification.
        #[test]
        fn all_looks_on_past_an_implicit_cd_and_past_a_function() {
            // Past the implicit cd, `--all` looks for programs too: a
            // directory's name, with its slash, is never also a program's,
            // so it finds none. Past the function `g3_typed` it finds the
            // programs of the name, which `--type` names once, as `file`.
            let (ran, _, _) = typed(
                "type --all g3_place/; type -a -t g3_place/; \
                 function g3_typed; end; type -a -t g3_typed fg",
            );
            assert_eq!(
                ran.output,
                "g3_place/ is an implicit cd command\nimplicit-cd\n\
                     function\nfile\nbuiltin\n"
            );
            assert_eq!((ran.errors.as_str(), ran.status), ("", 0));
        }

        /// Verifies: REQ-SHELL-29. Technique: partition. Oracle: specification.
        #[test]
        fn a_function_defined_interactively_is_shown_with_its_definition() {
            let (ran, _, _) = typed("function g3_shown\necho hi\nend\ntype g3_shown");
            assert_eq!(
                ran.output,
                "g3_shown is a function with definition\n\
                 # Defined interactively\nfunction g3_shown\n    echo hi\nend\n"
            );
        }

        /// Verifies: REQ-SHELL-369. Technique: partition. Oracle: specification.
        #[test]
        fn a_function_from_a_file_or_from_source_names_where() {
            let file = atomos_aosh_tempfile::new_dir().expect("a directory");
            let path = file.path().join("g3_filed.fish");
            std::fs::write(&path, "\nfunction g3_filed\n  true\nend\n").expect("a script");
            let path = path.to_str().expect("UTF-8");
            let (ran, _, _) = typed(&format!(
                "source {path}; type --short g3_filed; \
                 echo 'function g3_sourced; end' | source; type -s g3_sourced; \
                 type --color=always g3_filed >/dev/null; echo $status"
            ));
            assert_eq!(
                ran.output,
                format!(
                    "g3_filed is a function (Defined in {path} @ line 2)\n\
                     g3_sourced is a function (Defined via `source`)\n0\n"
                )
            );
        }

        /// Verifies: REQ-SHELL-373. Technique: partition. Oracle: specification.
        #[test]
        fn a_name_found_nowhere_fails_with_its_message() {
            let (ran, _, _) = typed("type g3_nowhere");
            assert_eq!((ran.output.as_str(), ran.status), ("", 1));
            assert!(
                ran.errors.contains("Could not find 'g3_nowhere'"),
                "{}",
                ran.errors
            );
        }
    }

    mod options {
        use super::typed;

        /// Verifies: REQ-SHELL-30. Technique: partition. Oracle: specification.
        #[test]
        fn type_prints_the_kind_of_each_reading() {
            let (ran, _, _) = typed(
                "function g3_kind; end; type --type g3_kind fg g3_place/ g3_typed; \
                 type -t -a g3_typed",
            );
            assert_eq!(ran.output, "function\nbuiltin\nimplicit-cd\nfile\nfile\n");
        }

        /// Verifies: REQ-SHELL-372. Technique: partition. Oracle: specification.
        #[test]
        fn all_prints_every_reading_in_order() {
            let (ran, first, second) =
                typed("function g3_typed; end; type --all --short g3_typed; type -a fg");
            assert_eq!(
                ran.output,
                format!(
                    "g3_typed is a function (Defined interactively)\n\
                     g3_typed is {first}/g3_typed\ng3_typed is {second}/g3_typed\n\
                     fg is a builtin\n"
                )
            );
        }

        /// Verifies: REQ-SHELL-367. Technique: partition. Oracle: specification.
        #[test]
        fn path_prints_a_program_s_path_or_a_function_s_file() {
            // A function defined at the prompt has no file: fish 4.10.0's
            // `type` prints an empty line for it (its code; type.rst says
            // "nothing"), which the Shell keeps.
            let (ran, first, _) = typed(
                "type --path g3_typed; set -l g3_file $PWD/g3_filed.fish; \
                 echo 'function g3_filed; end' > $g3_file; source $g3_file; \
                 type -p g3_filed; echo $g3_file; \
                 function g3_shown; end; type --path g3_shown; echo $status; \
                 type -p g3_nowhere; echo $status",
            );
            let lines: Vec<&str> = ran.output.lines().collect();
            assert_eq!(lines.len(), 6, "{lines:?}");
            assert_eq!(lines[0], format!("{first}/g3_typed"));
            assert_eq!(lines[1], lines[2], "the function's file");
            assert_eq!(lines[3..], ["", "0", "1"]);
            assert_eq!(ran.errors, "", "--path is silent where nothing is found");
        }

        /// Verifies: REQ-SHELL-368. Technique: partition. Oracle: specification.
        #[test]
        fn force_path_prints_the_program_behind_a_function_or_a_builtin() {
            let (ran, first, _) = typed(
                "function g3_typed; end; type -P g3_typed; type --force-path fg; echo $status",
            );
            assert_eq!(ran.output, format!("{first}/g3_typed\n1\n"));
        }

        /// Verifies: REQ-SHELL-370. Technique: partition. Oracle: specification.
        #[test]
        fn no_functions_skips_the_function_of_the_name() {
            let (ran, first, _) = typed("function g3_typed; end; type --no-functions g3_typed");
            assert_eq!(ran.output, format!("g3_typed is {first}/g3_typed\n"));
        }

        /// Verifies: REQ-SHELL-371. Technique: decision-table. Oracle: specification.
        #[test]
        fn query_prints_nothing_and_answers_by_its_status() {
            let (ran, _, _) = typed(
                "function g3_queried; end; \
                 type -q g3_nowhere g3_queried; echo $status; type --quiet fg; echo $status; \
                 type -q g3_place/; echo $status; type -q g3_typed; echo $status; \
                 type -q g3_nowhere; echo $status",
            );
            assert_eq!(ran.output, "0\n0\n0\n0\n1\n");
            assert_eq!(ran.errors, "");
        }

        /// Verifies: REQ-SHELL-365. Technique: partition. Oracle: specification.
        #[test]
        fn help_is_asked_and_succeeds() {
            let (ran, _, _) = typed(
                "function __fish_print_help; echo help for $argv; end; type --help; echo $status; \
                 functions -e __fish_print_help",
            );
            assert_eq!(ran.output, "help for type\n0\n");
        }
    }

    mod refusals {
        use super::typed;

        /// Verifies: REQ-SHELL-31. Technique: decision-table. Oracle: specification.
        #[test]
        fn exclusive_or_unknown_options_fail_with_status_two() {
            for script in [
                "type -q -p fg",
                "type -t -P fg",
                "type --path --type fg",
                "type --g3-unknown fg",
                "type --all=x fg",
                "type --color",
                "type --color=sometimes fg",
            ] {
                let (ran, _, _) = typed(script);
                assert_eq!((ran.output.as_str(), ran.status), ("", 2), "{script}");
                assert!(ran.errors.contains("type"), "{script}: {}", ran.errors);
            }
        }
    }
}
