// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/functions.rs`; split by concern without
//! `unwrap` or `panic!`, the message catalogue's look-up cut, its module and
//! names by atomos's rules and its tests added.
//!
//! The `functions` builtin: lists, prints, queries, erases, copies and
//! describes functions, reports where one was defined, and lists the
//! event handlers (`doc_src/cmds/functions.rst`).

use atomos_aosh_common::{EscapeFlags, EscapeStringStyle, escape_string};
use atomos_aosh_widestring::bytes2wcstring;

use super::prelude::*;
use crate::{
    builtins::Error,
    common::{reformat_for_screen, valid_func_name},
    error_format, error_text, event,
    function::{self, FunctionProperties},
    highlight::highlight_and_colourise,
    parse_util::{apply_indents, compute_indents},
    parser_keywords::parser_keywords_is_reserved,
    termsize::termsize_last,
};

/// The name the command's messages carry.
const CMD: &wstr = L!("functions");

/// What `functions` was asked to do.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each field is one switch of the command line, set apart from the others"
)]
#[derive(Default)]
struct Options<'args> {
    print_help: bool,
    erase: bool,
    list: bool,
    show_hidden: bool,
    query: bool,
    copy: bool,
    report_metadata: bool,
    no_metadata: bool,
    verbose: bool,
    handlers: bool,
    colour: Colour,
    handlers_type: Option<&'args wstr>,
    description: Option<&'args wstr>,
}

/// The letter `--no-details`, which has none of its own, is answered with.
const NO_METADATA_SHORT: char = '\x02';

const SHORT_OPTIONS: &wstr = L!("Ht:Dacd:ehnqv");
#[rustfmt::skip]
const LONG_OPTIONS: &[WOption] = &[
    wopt(L!("erase"), ArgType::NoArgument, 'e'),
    wopt(L!("description"), ArgType::RequiredArgument, 'd'),
    wopt(L!("names"), ArgType::NoArgument, 'n'),
    wopt(L!("all"), ArgType::NoArgument, 'a'),
    wopt(L!("help"), ArgType::NoArgument, 'h'),
    wopt(L!("query"), ArgType::NoArgument, 'q'),
    wopt(L!("copy"), ArgType::NoArgument, 'c'),
    wopt(L!("details"), ArgType::NoArgument, 'D'),
    wopt(L!("no-details"), ArgType::NoArgument, NO_METADATA_SHORT),
    wopt(L!("verbose"), ArgType::NoArgument, 'v'),
    wopt(L!("handlers"), ArgType::NoArgument, 'H'),
    wopt(L!("handlers-type"), ArgType::RequiredArgument, 't'),
    wopt(L!("color"), ArgType::RequiredArgument, COLOUR_OPTION_CHAR),
];

/// Reads the options of `functions` into `opts`, and answers where the
/// names begin.
fn parse_cmd_opts<'args>(
    opts: &mut Options<'args>,
    argv: &mut [&'args wstr],
    parser: &mut Parser,
    streams: &mut IoStreams,
) -> Result<usize, ErrorCode> {
    let print_hints = false;
    let mut w = WGetopter::new(SHORT_OPTIONS, LONG_OPTIONS, argv);
    while let Some(opt) = w.next_opt() {
        match (opt, w.woptarg) {
            ('v', _) => opts.verbose = true,
            ('e', _) => opts.erase = true,
            ('D', _) => opts.report_metadata = true,
            (NO_METADATA_SHORT, _) => opts.no_metadata = true,
            ('d', Some(description)) => opts.description = Some(description),
            ('n', _) => opts.list = true,
            ('a', _) => opts.show_hidden = true,
            ('h', _) => opts.print_help = true,
            ('q', _) => opts.query = true,
            ('c', _) => opts.copy = true,
            ('H', _) => opts.handlers = true,
            ('t', Some(kind)) => {
                opts.handlers = true;
                opts.handlers_type = Some(kind);
            }
            (COLOUR_OPTION_CHAR, Some(when)) => {
                opts.colour = Colour::read(streams, CMD, when)?;
            }
            (':', _) => {
                builtin_missing_argument(
                    parser,
                    streams,
                    CMD,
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
                    CMD,
                    argv[w.wopt_index - 1],
                    print_hints,
                );
                return Err(STATUS_INVALID_ARGS);
            }
            // The reader answers every other option with '?', and gives each
            // option that takes an argument its argument whenever it answers
            // with it.
            _ => {
                builtin_unknown_option(parser, streams, CMD, argv[w.wopt_index - 1], print_hints);
                return Err(STATUS_INVALID_ARGS);
            }
        }
    }
    Ok(w.wopt_index)
}

/// Says that the arguments were refused for `message`, with the trailer.
fn refused(parser: &Parser, streams: &mut IoStreams, message: Error<'_>) {
    message.cmd(CMD).full_trailer(parser).finish(streams);
}

/// Runs `functions`: as its options ask, lists, prints, queries, erases,
/// copies or describes functions, reports where one was defined, or lists
/// the event handlers.
///
/// # Errors
///
/// 1 where a query finds none of its names, a function to describe or to
/// copy does not exist or one of the new name does, and, when printing,
/// the count of the names that are no function; 2 for a refused option or
/// combination, a wrong count of names, or an invalid new name.
pub fn functions(
    parser: &mut Parser,
    streams: &mut IoStreams,
    args: &mut [&wstr],
) -> BuiltinResult {
    let mut opts = Options::default();
    let optind = parse_cmd_opts(&mut opts, args, parser, streams)?;

    // Shadow our args with the positionals
    let args = &args[optind..];

    if opts.print_help {
        builtin_print_error_trailer(parser, streams.error, CMD);
        return Ok(SUCCESS);
    }

    let modes = [
        opts.description.is_some(),
        opts.erase,
        opts.list,
        opts.query,
        opts.copy,
    ];
    if modes.into_iter().filter(|&set| set).count() > 1
        || (opts.report_metadata && opts.no_metadata)
    {
        refused(parser, streams, error_text!(Error::INVALID_OPT_COMBO));
        return Err(STATUS_INVALID_ARGS);
    }

    if opts.erase {
        for arg in args {
            function::remove(arg);
        }
        // Historical - this never failed?
        return Ok(SUCCESS);
    }
    if let Some(description) = opts.description {
        return describe(parser, streams, args, description);
    }
    if opts.report_metadata {
        return details(parser, streams, args, opts.verbose);
    }
    if opts.handlers {
        return handlers(streams, opts.handlers_type.unwrap_or(L!("")));
    }
    if opts.query {
        // Query means *any of the names exist*.
        let found = args.iter().any(|arg| function::exists(arg, parser));
        return found.then_some(SUCCESS).ok_or(STATUS_CMD_ERROR);
    }
    if opts.list || args.is_empty() {
        list(parser, streams, &opts);
        return Ok(SUCCESS);
    }
    if opts.copy {
        return copy(parser, streams, args);
    }
    print_definitions(parser, streams, args, &opts)
}

/// Sets the description of the one function `args` names.
fn describe(
    parser: &mut Parser,
    streams: &mut IoStreams,
    args: &[&wstr],
    description: &wstr,
) -> BuiltinResult {
    let &[name] = args else {
        refused(
            parser,
            streams,
            error_text!("Expected exactly one function name"),
        );
        return Err(STATUS_INVALID_ARGS);
    };
    if !function::exists(name, parser) {
        refused(
            parser,
            streams,
            error_format!("Function '%s' does not exist", name),
        );
        return Err(STATUS_CMD_ERROR);
    }
    function::set_desc(name, description.into(), parser);
    Ok(SUCCESS)
}

/// Reports where the one function `args` names was defined, and, `verbose`,
/// four lines more: a historical `n/a`, its line, whether it shadows its
/// caller's scope and its description.
fn details(
    parser: &mut Parser,
    streams: &mut IoStreams,
    args: &[&wstr],
    verbose: bool,
) -> BuiltinResult {
    let &[name] = args else {
        error_format!(
            Error::UNPEXP_ARG_COUNT_WITH_CTX,
            // Named as "--details" whatever option came last: `functions
            // --details --verbose foo bar` is about --details.
            "--details",
            1,
            args.len()
        )
        .cmd(CMD)
        .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    };
    let props = function::get_props_autoload(name, parser);
    let file = props.as_ref().map_or(L!("n/a"), |props| {
        props.definition_file().unwrap_or(L!("stdin"))
    });
    streams.out.appendln(file);
    if verbose {
        // "copy_place", historical.
        streams.out.appendln(L!("n/a"));
        let line = props.as_ref().map_or(0, |props| props.definition_lineno());
        streams.out.appendln(&line.to_wstring());
        let (shadowing, description) = match &props {
            Some(props) => (
                if props.shadow_scope {
                    L!("scope-shadowing")
                } else {
                    L!("no-scope-shadowing")
                },
                minimally_escaped(&props.description),
            ),
            None => (L!("n/a"), L!("n/a").to_owned()),
        };
        streams.out.appendln(shadowing);
        streams.out.appendln(&description);
    }
    // Historical - this never failed?
    Ok(SUCCESS)
}

/// `description` on one line, minimally escaped; an empty one stays empty.
fn minimally_escaped(description: &wstr) -> WString {
    if description.is_empty() {
        return WString::new();
    }
    escape_string(
        description,
        EscapeStringStyle::Script(EscapeFlags {
            no_printables: true,
            no_quoted: true,
            ..Default::default()
        }),
    )
}

/// Lists the event handlers of `kind`, every one for an empty `kind`.
fn handlers(streams: &mut IoStreams, kind: &wstr) -> BuiltinResult {
    if !kind.is_empty() && !event::EVENT_FILTER_NAMES.contains(&kind) {
        error_format!(
            "Expected %s for %s",
            "generic | variable | signal | exit | job-id",
            "--handlers-type",
        )
        .cmd(CMD)
        .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }
    event::print(streams, kind);
    Ok(SUCCESS)
}

/// Lists the names of the functions, sorted: one a line, or, where the
/// output is coloured, joined by commas and wrapped to the terminal.
fn list(parser: &Parser, streams: &mut IoStreams, opts: &Options<'_>) {
    let mut names = function::get_names(opts.show_hidden, parser.vars());
    names.sort();
    if opts.colour.enabled(streams) {
        let mut joined = WString::new();
        for (index, name) in names.iter().enumerate() {
            if index != 0 {
                joined.push_utfstr(L!(", "));
            }
            joined.push_utfstr(name);
        }
        streams
            .out
            .append(&reformat_for_screen(&joined, &termsize_last()));
    } else {
        for name in names {
            streams.out.appendln(&name);
        }
    }
}

/// Copies the function `args[0]` to a new one, `args[1]`.
fn copy(parser: &mut Parser, streams: &mut IoStreams, args: &[&wstr]) -> BuiltinResult {
    let &[current, new] = args else {
        refused(
            parser,
            streams,
            error_text!(
                "Expected exactly two names (current function name, and new function name)"
            ),
        );
        return Err(STATUS_INVALID_ARGS);
    };
    if !function::exists(current, parser) {
        refused(
            parser,
            streams,
            error_format!("Function '%s' does not exist", current),
        );
        return Err(STATUS_CMD_ERROR);
    }
    if !valid_func_name(new) || parser_keywords_is_reserved(new) {
        refused(
            parser,
            streams,
            error_format!("Illegal function name '%s'", new),
        );
        return Err(STATUS_INVALID_ARGS);
    }
    if function::exists(new, parser) {
        refused(
            parser,
            streams,
            error_format!(
                "Function '%s' already exists. Cannot create copy of '%s'",
                new,
                current
            ),
        );
        return Err(STATUS_CMD_ERROR);
    }
    let copied = function::copy(current, new.into(), parser);
    copied.then_some(SUCCESS).ok_or(STATUS_CMD_ERROR)
}

/// The definition of the function `name` as `functions` prints it: a
/// comment of where it was defined, unless `--no-details`, then its code,
/// indented where it was defined interactively.
fn definition(props: &FunctionProperties, name: &wstr, no_metadata: bool) -> WString {
    let code = props.annotated_definition(name);
    let mut definition = if no_metadata {
        code
    } else {
        let comment = match props.definition_file() {
            Some(path) if path == "-" => L!("Defined via `source`").to_owned(),
            Some(path) => sprintf!("Defined in %s @ line %d", path, props.definition_lineno()),
            None => L!("Defined interactively").to_owned(),
        };
        sprintf!("# %s\n%s", comment, code)
    };
    if props.definition_file().is_none() {
        definition = apply_indents(&definition, &compute_indents(&definition));
    }
    definition
}

/// Prints the definition of each function `args` names, a blank line
/// between two.
///
/// # Errors
///
/// The count of the names that are no function.
fn print_definitions(
    parser: &mut Parser,
    streams: &mut IoStreams,
    args: &[&wstr],
    opts: &Options<'_>,
) -> BuiltinResult {
    let mut missing: c_int = 0;
    let mut first = true;
    for arg in args {
        let Some(props) = function::get_props_autoload(arg, parser) else {
            missing += 1;
            first = false;
            continue;
        };
        if !first {
            streams.out.append(L!("\n"));
        }
        first = false;
        let definition = definition(&props, arg, opts.no_metadata);
        if opts.colour.enabled(streams) {
            streams.out.append(&bytes2wcstring(&highlight_and_colourise(
                &definition,
                &mut parser.context(),
            )));
        } else {
            streams.out.append(&definition);
        }
    }
    BuiltinResult::from_dynamic(missing)
}

#[cfg(test)]
mod tests {
    use crate::builtins::tests::ran;

    mod listings {
        use super::ran;
        use crate::builtins::function::tests::DefaultSignals;

        /// Verifies: REQ-SHELL-38. Technique: partition. Oracle: specification.
        #[test]
        fn names_lists_functions_sorted_and_hidden_ones_only_with_all() {
            let ran = ran(
                "function g3_listed_b; end; function g3_listed_a; end; function _g3_hidden; end; \
                 functions | string match 'g3_listed_*'; functions --names | string match -q _g3_hidden; \
                 echo $status; functions -n -a | string match _g3_hidden; \
                 functions --color=always | string join ' ' | string match -qr 'g3_listed_a,\\s+g3_listed_b'; \
                 echo $status; functions -e g3_listed_a g3_listed_b _g3_hidden",
            );
            assert_eq!(ran.output, "g3_listed_a\ng3_listed_b\n1\n_g3_hidden\n0\n");
        }

        /// Verifies: REQ-SHELL-374. Technique: decision-table. Oracle: specification.
        #[test]
        fn query_succeeds_where_any_name_is_a_function() {
            let ran = ran("function g3_queried; end; \
                 functions --query g3_queried; echo $status; \
                 functions -q g3_none g3_queried; echo $status; \
                 functions -q g3_none g3_none2; echo $status; functions -q; echo $status; \
                 functions -e g3_queried");
            assert_eq!(ran.output, "0\n0\n1\n1\n");
        }

        /// Verifies: REQ-SHELL-375. Technique: partition. Oracle: specification.
        #[test]
        fn erase_removes_the_functions_and_never_fails() {
            let ran = ran(
                "function g3_erased; end; functions -e g3_erased g3_never; echo $status; \
                 functions -q g3_erased; echo $status",
            );
            assert_eq!(ran.output, "0\n1\n");
        }

        /// Verifies: REQ-SHELL-376. Technique: partition. Oracle: specification.
        #[test]
        fn copy_makes_a_new_function_of_the_same_body() {
            let ran = ran("function g3_original -a one\necho copied $one\nend\n\
                 functions -c g3_original g3_copy; echo $status; g3_copy x; \
                 functions --no-details g3_copy; functions -e g3_original g3_copy");
            assert_eq!(
                ran.output,
                "0\ncopied x\nfunction g3_copy --argument-names one\n    echo copied $one\nend\n"
            );
        }

        /// Verifies: REQ-SHELL-377. Technique: partition. Oracle: specification.
        #[test]
        fn description_changes_the_description_of_one_function() {
            let ran = ran(
                "function g3_described; end; functions --description description1 g3_described; \
                 echo $status; functions g3_described | string match -q '*description1*'; echo $status; \
                 functions -e g3_described",
            );
            assert_eq!(ran.output, "0\n0\n");
        }

        /// Verifies: REQ-SHELL-378. Technique: partition. Oracle: specification.
        #[test]
        fn handlers_lists_the_handlers_of_a_type_or_every_one() {
            // A signal no harness relies on; its handler, the Shell's, put
            // back to the default once the test ends, failed or not.
            let _default = DefaultSignals;
            let ran = ran(
                "function g3_usr1_a --on-signal USR1; end; function g3_usr1_b --on-signal USR1; end; \
                 functions --handlers-type signal | string match -er 'Event signal|g3_usr1'; \
                 functions --handlers | string match -q 'SIGUSR1 g3_usr1_a'; echo $status; \
                 functions -e g3_usr1_a g3_usr1_b",
            );
            assert_eq!(
                ran.output,
                "Event signal\nSIGUSR1 g3_usr1_a\nSIGUSR1 g3_usr1_b\n0\n"
            );
        }

        /// Verifies: REQ-SHELL-366. Technique: partition. Oracle: specification.
        #[test]
        fn help_writes_the_trailer_and_succeeds() {
            let ran = ran("functions --help");
            assert_eq!(ran.status, 0);
            assert!(
                ran.errors
                    .contains("(Type 'help functions' for related documentation)"),
                "{}",
                ran.errors
            );
        }
    }

    mod definitions {
        use super::ran;

        /// Verifies: REQ-SHELL-39. Technique: partition. Oracle: specification.
        #[test]
        fn definitions_are_printed_in_order_with_where_they_were_defined() {
            let ran = ran(
                "function g3_first\ntrue\nend\necho 'function g3_second; echo tttt; end' | source; \
                 functions g3_first g3_missing g3_second; echo $status; \
                 functions --color=never --no-details g3_first; \
                 functions --color=always g3_first | string match -q '*g3_first*'; echo $status; \
                 functions -e g3_first g3_second",
            );
            // Each line as fish's checks read it, without the spaces around.
            let lines: Vec<&str> = ran.output.lines().map(str::trim).collect();
            assert_eq!(
                lines,
                [
                    "# Defined interactively",
                    "function g3_first",
                    "true",
                    "end",
                    "",
                    "# Defined via `source`",
                    "function g3_second",
                    "echo tttt;",
                    "end",
                    "1",
                    "function g3_first",
                    "true",
                    "end",
                    "0",
                ]
            );
        }

        /// Verifies: REQ-SHELL-39. Technique: partition. Oracle: specification.
        #[test]
        fn a_function_from_a_file_names_its_file_and_line() {
            let file = atomos_aosh_tempfile::new_dir().expect("a directory");
            let path = file.path().join("g3_filed.fish");
            std::fs::write(&path, "\nfunction g3_filed -S -d 'line 1\nline 2'\nend\n")
                .expect("a script");
            let path = path.to_str().expect("UTF-8");
            let ran = ran(&format!(
                "source {path}; functions g3_filed | string match '# *'; \
                 functions --details g3_filed; \
                 functions --details --verbose g3_filed; functions -e g3_filed"
            ));
            assert_eq!(
                ran.output,
                format!(
                    "# Defined in {path} @ line 2\n{path}\n{path}\nn/a\n2\n\
                     no-scope-shadowing\nline 1\\nline 2\n"
                )
            );
        }

        /// Verifies: REQ-SHELL-379. Technique: partition. Oracle: specification.
        #[test]
        fn details_name_stdin_source_or_n_a() {
            let ran = ran(
                "function g3_interactive; end; functions -D g3_interactive; \
                 echo 'function g3_sourced; end' | source; functions -Dv g3_sourced; \
                 functions --details --verbose g3_none; functions -e g3_interactive g3_sourced",
            );
            assert_eq!(
                ran.output,
                "stdin\n-\nn/a\n1\nscope-shadowing\n\nn/a\nn/a\n0\nn/a\nn/a\n"
            );
        }
    }

    mod refusals {
        use super::ran;

        /// Verifies: REQ-SHELL-40. Technique: decision-table. Oracle: specification.
        #[test]
        fn refused_requests_fail_and_say_why() {
            for (script, status, message) in [
                (
                    "functions --details g3_a g3_b",
                    2,
                    "functions: --details: expected 1 arguments; got 2",
                ),
                (
                    "functions --no-details --details g3_a",
                    2,
                    "functions: invalid option combination",
                ),
                (
                    "functions -e -q g3_a",
                    2,
                    "functions: invalid option combination",
                ),
                (
                    "functions -c g3_first",
                    2,
                    "functions: Expected exactly two names (current function name, and new function name)",
                ),
                (
                    "functions -c g3_unknown copy",
                    1,
                    "functions: Function 'g3_unknown' does not exist",
                ),
                (
                    "functions -c -- g3_to_copy -invalid_name",
                    2,
                    "functions: Illegal function name '-invalid_name'",
                ),
                (
                    "functions -c -- g3_to_copy function",
                    2,
                    "functions: Illegal function name 'function'",
                ),
                (
                    "functions -c -- g3_to_copy g3_to_copy",
                    1,
                    "functions: Function 'g3_to_copy' already exists. Cannot create copy of 'g3_to_copy'",
                ),
                (
                    "functions --description ''",
                    2,
                    "functions: Expected exactly one function name",
                ),
                (
                    "functions --description x g3_unknown",
                    1,
                    "functions: Function 'g3_unknown' does not exist",
                ),
                (
                    "functions -t invalid_type",
                    2,
                    "functions: Expected generic | variable | signal | exit | job-id for --handlers-type",
                ),
                (
                    "functions --banana",
                    2,
                    "functions: --banana: unknown option",
                ),
                (
                    "functions --all=arg",
                    2,
                    "functions: --all=arg: option does not take an argument",
                ),
                (
                    "functions --color=invalid",
                    2,
                    "functions: Invalid value for '--color' option: 'invalid'. Expected 'always', 'never', or 'auto'",
                ),
                (
                    "functions --color",
                    2,
                    "functions: --color: option requires an argument",
                ),
            ] {
                let ran = ran(&format!(
                    "function g3_to_copy; end; {script}; echo $status; functions -e g3_to_copy"
                ));
                assert_eq!(ran.output, format!("{status}\n"), "{script}");
                assert_eq!(
                    ran.errors.lines().next(),
                    Some(message),
                    "{script}: {}",
                    ran.errors
                );
            }
        }
    }
}
