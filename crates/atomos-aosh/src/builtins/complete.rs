// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/complete.rs`; split by concern without
//! `unwrap`, `expect` or `panic!`, the message catalogue's look-up cut, its
//! names by atomos's rules and its tests added.
//!
//! The `complete` builtin: defines, erases and prints the completions of
//! commands, and completes a command line as the Tab key would
//! (`doc_src/cmds/complete.rst`). The completions themselves are
//! `crate::complete`'s.

use atomos_aosh_common::{UnescapeFlags, UnescapeStringStyle, unescape_string};
use atomos_aosh_wcstringutil::string_suffixes_string;
use atomos_aosh_widestring::bytes2wcstring;

use super::prelude::*;
use crate::{
    builtins::Error,
    complete::{
        ArgumentPolicy, CompleteFlags, CompleteOptionType, CompletionRequestOptions,
        FileCompletionPolicy, WantsSuffix, complete_add, complete_add_wrapper, complete_print,
        complete_remove, complete_remove_all, complete_remove_wrapper,
    },
    error_format, error_text,
    highlight::highlight_and_colourise,
    operation_context::OperationContext,
    parse_constants::ParseErrorList,
    parse_util::{detect_errors_in_argument_list, detect_parse_errors, get_token_extent},
    proc::is_interactive_session,
    reader::{commandline_get_state, completion_apply_to_command_line},
};

/// The switches a definition is for: each short letter, each GNU-style
/// long option (`--name`), each old-style long option (`-name`); none for
/// a definition of the command's arguments.
#[derive(Debug, Default)]
struct Switches {
    short: WString,
    gnu: Vec<WString>,
    old: Vec<WString>,
}

impl Switches {
    /// Whether no switch is named.
    fn is_empty(&self) -> bool {
        self.short.is_empty() && self.gnu.is_empty() && self.old.is_empty()
    }

    /// Each switch with its type.
    fn each(&self) -> impl Iterator<Item = (WString, CompleteOptionType)> + '_ {
        let short = self
            .short
            .chars()
            .map(|letter| (WString::from(&[letter][..]), CompleteOptionType::Short));
        let gnu = self
            .gnu
            .iter()
            .map(|name| (name.clone(), CompleteOptionType::DoubleLong));
        let old = self
            .old
            .iter()
            .map(|name| (name.clone(), CompleteOptionType::SingleLong));
        short.chain(gnu).chain(old)
    }
}

/// What a definition gives the switches it is for.
struct Definition<'a> {
    argument_policy: ArgumentPolicy,
    condition: &'a [WString],
    comp: &'a wstr,
    desc: &'a wstr,
    flags: CompleteFlags,
}

/// Adds the definition for each switch of one command or path, or for its
/// arguments where no switch is named. This is needed since `complete`
/// allows several switches on a single command line, like `complete -s a -s
/// b -s c`, but `complete_add` takes one.
fn add_for(cmd: &wstr, cmd_is_path: bool, switches: &Switches, definition: &Definition<'_>) {
    let add = |option: WString, option_type: CompleteOptionType| {
        complete_add(
            cmd.to_owned(),
            cmd_is_path,
            option,
            option_type,
            definition.argument_policy,
            definition.condition.to_vec(),
            definition.comp.to_owned(),
            definition.desc.to_owned(),
            definition.flags,
        );
    };
    if switches.is_empty() {
        add(WString::new(), CompleteOptionType::ArgsOnly);
    }
    for (option, option_type) in switches.each() {
        add(option, option_type);
    }
}

/// Erases the switches named, or the wrapped commands, of one command or
/// path; all of its completions where neither is named.
fn remove_for(cmd: &wstr, cmd_is_path: bool, switches: &Switches, wrap_targets: &[WString]) {
    if switches.is_empty() && wrap_targets.is_empty() {
        complete_remove_all(cmd.to_owned(), cmd_is_path, /*explicit=*/ true);
        return;
    }
    for (option, option_type) in switches.each() {
        complete_remove(cmd.to_owned(), cmd_is_path, &option, option_type);
    }
    for wrap_target in wrap_targets {
        complete_remove_wrapper(cmd.to_owned(), wrap_target);
    }
}

/// Values used for long-only options.
const OPT_ESCAPE: char = '\x01';

/// The message for an empty switch's name.
const OPTION_REQUIRES_NON_EMPTY_STRING: &wstr = L!("%s requires a non-empty string");

/// The short options of `complete`.
const SHORT_OPTIONS: &wstr = L!("a:c:p:s:l:o:d:fFrxeuAn:C::w:hk");
/// The long options of `complete`.
const LONG_OPTIONS: &[WOption] = &[
    wopt(L!("exclusive"), ArgType::NoArgument, 'x'),
    wopt(L!("no-files"), ArgType::NoArgument, 'f'),
    wopt(L!("force-files"), ArgType::NoArgument, 'F'),
    wopt(L!("require-parameter"), ArgType::NoArgument, 'r'),
    wopt(L!("path"), ArgType::RequiredArgument, 'p'),
    wopt(L!("command"), ArgType::RequiredArgument, 'c'),
    wopt(L!("short-option"), ArgType::RequiredArgument, 's'),
    wopt(L!("long-option"), ArgType::RequiredArgument, 'l'),
    wopt(L!("old-option"), ArgType::RequiredArgument, 'o'),
    wopt(L!("description"), ArgType::RequiredArgument, 'd'),
    wopt(L!("arguments"), ArgType::RequiredArgument, 'a'),
    wopt(L!("erase"), ArgType::NoArgument, 'e'),
    wopt(L!("unauthoritative"), ArgType::NoArgument, 'u'),
    wopt(L!("authoritative"), ArgType::NoArgument, 'A'),
    wopt(L!("condition"), ArgType::RequiredArgument, 'n'),
    wopt(L!("wraps"), ArgType::RequiredArgument, 'w'),
    wopt(L!("do-complete"), ArgType::OptionalArgument, 'C'),
    wopt(L!("help"), ArgType::NoArgument, 'h'),
    wopt(L!("keep-order"), ArgType::NoArgument, 'k'),
    wopt(L!("escape"), ArgType::NoArgument, OPT_ESCAPE),
    wopt(L!("color"), ArgType::RequiredArgument, COLOUR_OPTION_CHAR),
];

/// What a definition says of files and of the option's parameter: the
/// option that refuses files (`--no-files`, or `--exclusive`, which also
/// requires a parameter), whether files are forced, and whether a
/// parameter is required.
#[derive(Debug, Default)]
struct Files {
    refused_by: Option<&'static str>,
    forced: bool,
    requires_param: bool,
}

/// The line `complete -C` completes.
#[derive(Debug)]
enum Line {
    /// The command line being edited.
    Edited,
    /// The line given.
    Given(WString),
}

/// The options of `complete`, as given.
#[derive(Debug, Default)]
struct Options {
    remove: bool,
    switches: Switches,
    comp: WString,
    desc: WString,
    condition: Vec<WString>,
    /// `-C`, and the line it completes.
    do_complete: Option<Line>,
    cmd_to_complete: Vec<WString>,
    path: Vec<WString>,
    wrap_targets: Vec<WString>,
    preserve_order: bool,
    escape_output: bool,
    colour: Colour,
    files: Files,
}

impl Options {
    /// Whether the options define or erase nothing: then the definitions
    /// are printed.
    fn define_nothing(&self) -> bool {
        self.path.is_empty()
            && self.switches.is_empty()
            && !self.remove
            && self.comp.is_empty()
            && self.desc.is_empty()
            && self.condition.is_empty()
            && self.wrap_targets.is_empty()
            && self.files.refused_by.is_none()
            && !self.files.forced
            && !self.files.requires_param
    }
}

/// Takes a switch's name, refusing an empty one.
fn switch_name(
    name: &wstr,
    option: &str,
    cmd: &wstr,
    streams: &mut IoStreams,
) -> Result<WString, ErrorCode> {
    if name.is_empty() {
        error_format!(OPTION_REQUIRES_NON_EMPTY_STRING, option)
            .cmd(cmd)
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }
    Ok(name.to_owned())
}

/// Reads the options of `complete`, and a word left over: the line `-C`
/// completes, or else the command; none where help was printed. Files
/// both refused and forced are refused before the words left over, as fish
/// refuses them.
fn parse_options(
    parser: &mut Parser,
    streams: &mut IoStreams,
    argv: &mut [&wstr],
) -> Result<Option<Options>, ErrorCode> {
    let cmd = argv[0];
    let count = argv.len();
    let mut opts = Options::default();
    let mut w = WGetopter::new(SHORT_OPTIONS, LONG_OPTIONS, argv);
    while let Some(opt) = w.next_opt() {
        // A required argument is always there: wgetopt answers ':' without one.
        let required = w.woptarg.unwrap_or_default();
        match opt {
            'x' => {
                opts.files.refused_by = Some("--exclusive");
                opts.files.requires_param = true;
            }
            'f' => {
                opts.files.refused_by.get_or_insert("--no-files");
            }
            'F' => opts.files.forced = true,
            'r' => opts.files.requires_param = true,
            'k' => opts.preserve_order = true,
            'p' => opts.path.push(required.to_owned()),
            'c' => opts.cmd_to_complete.push(required.to_owned()),
            'd' => opts.desc = required.to_owned(),
            // These options were removed in commit 1911298 and are now no-ops.
            'u' | 'A' => {}
            's' => opts
                .switches
                .short
                .push_utfstr(&switch_name(required, "-s", cmd, streams)?),
            'l' => opts
                .switches
                .gnu
                .push(switch_name(required, "-l", cmd, streams)?),
            'o' => opts
                .switches
                .old
                .push(switch_name(required, "-o", cmd, streams)?),
            'a' => opts.comp = required.to_owned(),
            'e' => opts.remove = true,
            'n' => opts.condition.push(required.to_owned()),
            'w' => opts.wrap_targets.push(required.to_owned()),
            'C' => {
                opts.do_complete = Some(
                    w.woptarg
                        .map_or(Line::Edited, |line| Line::Given(line.to_owned())),
                );
            }
            OPT_ESCAPE => opts.escape_output = true,
            'h' => {
                builtin_print_help(parser, streams, cmd);
                return Ok(None);
            }
            ':' => {
                builtin_missing_argument(parser, streams, cmd, None, argv[w.wopt_index - 1], true);
                return Err(STATUS_INVALID_ARGS);
            }
            ';' => {
                builtin_unexpected_argument(parser, streams, cmd, argv[w.wopt_index - 1], true);
                return Err(STATUS_INVALID_ARGS);
            }
            COLOUR_OPTION_CHAR => {
                opts.colour = Colour::read(streams, cmd, required)?;
            }
            // An option `complete` does not know: wgetopt gives no other answer.
            _ => {
                builtin_unknown_option(parser, streams, cmd, argv[w.wopt_index - 1], true);
                return Err(STATUS_INVALID_ARGS);
            }
        }
    }

    if let (Some(refused_by), true) = (opts.files.refused_by, opts.files.forced) {
        // The reason for us not wanting files is `-x` (short for `-rf`), or `-f`.
        error_format!(
            Error::INVALID_OPT_COMBO_WITH_CTX,
            sprintf!("'%s' and '--force-files'", refused_by)
        )
        .cmd(cmd)
        .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }

    let optind = w.wopt_index;
    if optind != count {
        let left_over = argv[count - 1].to_owned();
        match &mut opts.do_complete {
            // Use one left-over arg as the do-complete argument
            // to enable `complete -C "git check"`.
            Some(line @ Line::Edited) if count == optind + 1 => *line = Line::Given(left_over),
            // Or use one left-over arg as the command to complete.
            None if opts.cmd_to_complete.is_empty() && count == optind + 1 => {
                opts.cmd_to_complete.push(left_over);
            }
            _ => {
                error_text!(Error::TOO_MANY_ARGUMENTS)
                    .cmd(cmd)
                    .full_trailer(parser)
                    .finish(streams);
                return Err(STATUS_INVALID_ARGS);
            }
        }
    }
    Ok(Some(opts))
}

/// Refuses conditions or arguments that do not parse.
fn check(
    opts: &Options,
    cmd: &wstr,
    parser: &Parser,
    streams: &mut IoStreams,
) -> Result<(), ErrorCode> {
    for condition_string in &opts.condition {
        let mut errors = ParseErrorList::new();
        if detect_parse_errors(condition_string, Some(&mut errors), false).is_err() {
            let prefix = WString::from(L!("-n '")) + &condition_string[..] + L!("'");
            for error in errors {
                Error::new(&error.describe_with_prefix(
                    condition_string,
                    &prefix,
                    parser.is_interactive(),
                    false,
                ))
                .cmd(cmd)
                .finish(streams);
            }
            return Err(STATUS_CMD_ERROR);
        }
    }

    if !opts.comp.is_empty()
        && let Err(description) = detect_errors_in_argument_list(&opts.comp, cmd)
    {
        let mut message = error_format!("%s: contains a syntax error", opts.comp);
        message.append_assign_to_message('\n');
        message.append_assign_to_message(&description);
        message.cmd(cmd).finish(streams);
        return Err(STATUS_CMD_ERROR);
    }
    Ok(())
}

/// Runs `complete`: completes a command line (`-C`), prints the
/// definitions where none is given, or adds or erases (`-e`) the one given.
///
/// # Errors
///
/// The status 2 for an unknown option, a missing or empty argument, too
/// many arguments or options that cannot go together; 1 for a condition
/// or arguments that do not parse, and for `-C` without a line outside an
/// interactive Shell.
pub fn complete(parser: &mut Parser, streams: &mut IoStreams, argv: &mut [&wstr]) -> BuiltinResult {
    let cmd = argv[0];
    let Some(opts) = parse_options(parser, streams, argv)? else {
        return Ok(SUCCESS);
    };
    check(&opts, cmd, parser, streams)?;

    if let Some(line) = &opts.do_complete {
        return complete_line(line, &opts, cmd, parser, streams);
    }
    if opts.define_nothing() {
        // No arguments that would add or remove anything specified, so we print the definitions of
        // all matching completions.
        if opts.cmd_to_complete.is_empty() {
            print_definitions(L!(""), streams, parser, opts.colour);
        }
        for cmd in &opts.cmd_to_complete {
            print_definitions(cmd, streams, parser, opts.colour);
        }
        return Ok(SUCCESS);
    }
    if opts.remove {
        for cmd in &opts.cmd_to_complete {
            remove_for(cmd, false, &opts.switches, &opts.wrap_targets);
        }
        for path in &opts.path {
            remove_for(path, true, &opts.switches, &opts.wrap_targets);
        }
        return Ok(SUCCESS);
    }
    let files = if opts.files.forced {
        FileCompletionPolicy::Force
    } else if opts.files.refused_by.is_some() {
        FileCompletionPolicy::Skip
    } else {
        FileCompletionPolicy::Inherit
    };
    let mut flags = CompleteFlags {
        wants_suffix: WantsSuffix::Auto,
        dont_sort: opts.preserve_order,
        ..Default::default()
    };
    // HACK: Don't escape tildes because at the beginning of a token they probably mean
    // $HOME, for example as produced by a recursive call to "complete -C".
    flags.dont_escape_tildes();
    let definition = Definition {
        argument_policy: ArgumentPolicy {
            files,
            requires_param: opts.files.requires_param,
        },
        condition: &opts.condition,
        comp: &opts.comp,
        desc: &opts.desc,
        flags,
    };
    for cmd in &opts.cmd_to_complete {
        add_for(cmd, false, &opts.switches, &definition);
    }
    for path in &opts.path {
        add_for(path, true, &opts.switches, &definition);
    }
    // Handle wrap targets (probably empty). We only wrap commands, not paths.
    for wrap_target in &opts.wrap_targets {
        for cmd in &opts.cmd_to_complete {
            complete_add_wrapper(cmd.clone(), wrap_target.clone());
        }
    }
    Ok(SUCCESS)
}

/// Prints the definitions of `cmd`'s completions (of every command's for
/// an empty one), highlighted where `--color` asks.
fn print_definitions(cmd: &wstr, streams: &mut IoStreams, parser: &mut Parser, colour: Colour) {
    let definitions = complete_print(cmd);
    if colour.enabled(streams) {
        streams.out.append(&bytes2wcstring(&highlight_and_colourise(
            &definitions,
            &mut parser.context(),
        )));
    } else {
        streams.out.append(&definitions);
    }
}

/// `complete -C`: prints each completion of the line given, or of the
/// command line being edited, as the line would read with it applied, and
/// its description.
fn complete_line(
    request: &Line,
    opts: &Options,
    cmd: &wstr,
    parser: &mut Parser,
    streams: &mut IoStreams,
) -> BuiltinResult {
    let have_do_complete_param = matches!(request, Line::Given(_));
    let do_complete_param = if let Line::Given(given) = request {
        given.clone()
    } else {
        // No argument given, try to use the current commandline.
        if !parser.interactive_initialised && !is_interactive_session() {
            error_text!("Can not get commandline in non-interactive mode")
                .cmd(cmd)
                .finish(streams);
            return Err(STATUS_CMD_ERROR);
        }
        commandline_get_state(true).text
    };

    let (token, _) = get_token_extent(&do_complete_param, do_complete_param.len());

    // Create a scoped transient command line, so that builtin_commandline will see our
    // argument, not the reader buffer.
    let _remove_transient = parser
        .libdata()
        .transient_commandline
        .scoped_replace(Some(do_complete_param.clone()));

    // Prevent accidental recursion (see fish-shell issue 6171).
    if parser.libdata().builtin_complete_current_commandline {
        return Ok(SUCCESS);
    }
    if !have_do_complete_param {
        parser.libdata_mut().builtin_complete_current_commandline = true;
    }

    let complete_options = CompletionRequestOptions::default();
    let (mut completions, _needs_load) =
        crate::complete::complete(&do_complete_param, complete_options, &mut parser.context());

    // Apply the same sort and deduplication treatment as pager completions
    crate::complete::sort_and_prioritise(&mut completions, complete_options);

    for next in completions {
        // Make a fake commandline, and then apply the completion to it.
        let faux_cmdline = &do_complete_param[token.clone()];
        let mut tmp_cursor = faux_cmdline.len();
        let mut line = completion_apply_to_command_line(
            &mut OperationContext::background_interruptible(parser.vars()),
            &next.completion,
            next.flags,
            faux_cmdline,
            &mut tmp_cursor,
            /*append_only=*/ false,
            /*is_unique=*/ false,
        );

        // completion_apply_to_command_line will append a space unless COMPLETE_NO_SPACE
        // is set. We don't want to set COMPLETE_NO_SPACE because that won't close
        // quotes. What we want is to close the quote, but not append the space. So we
        // just look for the space and clear it.
        if next.flags.suffix_type().is_some() && string_suffixes_string(L!(" "), &line) {
            line.pop();
        }

        if !opts.escape_output {
            line = raw(line);
        }

        // Append any description.
        if !next.description.is_empty() {
            line.push('\t');
            line.push_utfstr(&next.description);
        }
        line.push('\n');
        streams.out.append(&line);
    }

    parser.libdata_mut().builtin_complete_current_commandline = false;
    Ok(SUCCESS)
}

/// A completed line as raw text: the line is written as on a command line,
/// with backslashes and quotes, and printed unescaped
/// (fish-shell issue 1127). A line that cannot be unescaped is printed as
/// it reads.
fn raw(line: WString) -> WString {
    unescape_string(&line, UnescapeStringStyle::Script(UnescapeFlags::default())).unwrap_or(line)
}

#[cfg(test)]
mod tests {
    mod definitions {
        use crate::builtins::tests::ran;

        /// Verifies: REQ-SHELL-258, REQ-SHELL-259. Technique: partition. Oracle: specification.
        #[test]
        fn definitions_are_added_and_printed_as_the_commands_that_add_them() {
            let outcome = ran("complete -c g2c_alpha --no-files -a '(commandline)'; \
                 complete -p '/g2c test/beta1' -d 'desc, desc' -sZ; \
                 complete -c 'g2c test beta2' -r -d 'desc \\' desc2 [' -a 'foo bar'; \
                 complete -c g2c_beta -x -n false -A -u -o test; \
                 complete -c g2c_gamma -F -l fileoption; complete -c g2c_kept -k -l kept; \
                 complete g2c_delta -a bar; complete | string match '*g2c*'; \
                 complete -e g2c_alpha; complete -e -p '/g2c test/beta1'; complete -e 'g2c test beta2'; \
                 complete -e g2c_beta; complete -e g2c_gamma; complete -e g2c_kept; complete -e g2c_delta");
            assert_eq!(
                outcome.output,
                "complete --no-files g2c_alpha -a '(commandline)'\n\
                 complete -p '/g2c test/beta1' -s Z -d 'desc, desc'\n\
                 complete --require-parameter 'g2c test beta2' -d \"desc ' desc2 [\" -a 'foo bar'\n\
                 complete --exclusive g2c_beta -o test -n false\n\
                 complete --force-files g2c_gamma -l fileoption\n\
                 complete -k g2c_kept -l kept\n\
                 complete g2c_delta -a bar\n"
            );
            assert_eq!(outcome.errors, "");
        }

        /// Verifies: REQ-SHELL-259. Technique: partition. Oracle: specification.
        #[test]
        fn every_definition_is_printed_without_a_command_and_highlighted_on_request() {
            let outcome = ran(
                "complete -c g2c_all -a one; complete | string match '*g2c_all*'; \
                 set -l fish_color_command red; complete --color=always -c g2c_all | string match -qr '\\x1b'; echo $status; \
                 complete --color=never -c g2c_all; complete -e g2c_all",
            );
            assert_eq!(
                outcome.output,
                "complete g2c_all -a one\n0\ncomplete g2c_all -a one\n"
            );
        }

        /// Verifies: REQ-SHELL-258. Technique: partition. Oracle: specification.
        #[test]
        fn switches_and_wrapped_commands_are_erased_one_by_one_or_all_at_once() {
            let outcome = ran(
                "complete -c g2c_erase -s a -l bee -o sea; complete -c g2c_erase -w g2c_wrapped; \
                 complete -e -c g2c_erase -s a; complete -c g2c_erase; \
                 complete -e -c g2c_erase -l bee -o sea -w g2c_wrapped; complete -c g2c_erase; \
                 complete -c g2c_erase -s z; complete -e g2c_erase; complete -c g2c_erase; \
                 complete -p /g2c/erase -s q -l queue; complete -e -p /g2c/erase -s q; \
                 complete | string match '*/g2c/erase*'; complete -e -p /g2c/erase; \
                 complete | string match '*/g2c/erase*'; complete -e g2c_erase",
            );
            assert_eq!(
                outcome.output,
                "complete g2c_erase\ncomplete g2c_erase -o sea\ncomplete g2c_erase -l bee\n\
                 complete g2c_erase --wraps g2c_wrapped\ncomplete g2c_erase\n\
                 complete -p /g2c/erase -l queue\n"
            );
        }
    }

    mod lines {
        use super::super::raw;
        use crate::builtins::tests::{Shell, ran};
        use crate::prelude::WString;

        /// Verifies: REQ-SHELL-260. Technique: partition. Oracle: specification.
        #[test]
        fn a_line_is_completed_through_its_wrapped_commands() {
            let outcome = ran("function g2c_alpha1; echo $argv; end; \
                 complete -c g2c_alpha1 --no-files -a '(commandline)'; \
                 complete -c g2c_alpha2 --no-files -w 'g2c_alpha1 extra1'; \
                 complete -C'g2c_alpha1 arg1 '; complete --escape -C'g2c_alpha1 arg1 '; \
                 complete -C 'g2c_alpha2 arg2 '; \
                 complete -e g2c_alpha1; complete -e g2c_alpha2; functions -e g2c_alpha1");
            assert_eq!(
                outcome.output,
                "g2c_alpha1 arg1 \ng2c_alpha1\\ arg1\\ \ng2c_alpha1 extra1 arg2 \n"
            );
        }

        /// Verifies: REQ-SHELL-260. Technique: partition. Oracle: specification.
        #[test]
        fn completions_of_options_carry_their_descriptions() {
            let outcome = ran(
                "complete -c g2c_foo2 -s s -l long -xa 'hello-world goodbye-friend'; \
                 complete -c g2c_foo2 -l described -d 'it says'; \
                 complete -C'g2c_foo2 -sfrie'; complete -C'g2c_foo2 --long=frien'; \
                 complete -C'g2c_foo2 --desc'; complete -e g2c_foo2",
            );
            assert_eq!(
                outcome.output,
                "-sgoodbye-friend\n--long=goodbye-friend\n--described\tit says\n"
            );
        }

        /// Verifies: REQ-SHELL-260. Technique: partition. Oracle: specification.
        #[test]
        fn the_line_being_edited_is_completed_only_in_an_interactive_shell() {
            let outcome = ran("complete -C; echo $status");
            assert_eq!(outcome.output, "1\n");
            assert_eq!(
                outcome.errors,
                "complete: Can not get commandline in non-interactive mode\n"
            );
            let mut shell = Shell::new();
            shell.parser().interactive_initialised = true;
            let outcome = shell.ran("complete -C >/dev/null; echo $status");
            assert_eq!(
                (outcome.output.as_str(), outcome.errors.as_str()),
                ("0\n", "")
            );
        }

        /// Verifies: REQ-SHELL-260. Technique: partition. Oracle: specification.
        #[test]
        fn no_line_is_completed_while_the_edited_line_is_being_completed() {
            let mut shell = Shell::new();
            shell
                .parser()
                .libdata_mut()
                .builtin_complete_current_commandline = true;
            let outcome = shell.ran("complete -C 'complete'; echo $status");
            shell
                .parser()
                .libdata_mut()
                .builtin_complete_current_commandline = false;
            assert_eq!(outcome.output, "0\n");
        }

        /// Verifies: REQ-SHELL-260. Technique: partition. Oracle: specification; a line
        /// that cannot be unescaped is printed as it reads, where fish panicked.
        #[test]
        fn a_completed_line_is_printed_unescaped_or_as_it_reads_where_it_cannot_be() {
            assert_eq!(
                raw(WString::from_str("one\\ 'two three'")).to_string(),
                "one two three"
            );
            assert_eq!(raw(WString::from_str("ends in\\")).to_string(), "ends in\\");
        }
    }

    mod refusals {
        use crate::builtins::tests::ran;

        /// Verifies: REQ-SHELL-261. Technique: partition. Oracle: specification.
        #[test]
        fn empty_switch_names_are_refused() {
            let outcome = ran(
                "complete -c g2c_pkill -o ''; echo $status; complete -c g2c_pkill -l ''; \
                 complete -c g2c_pkill -s ''",
            );
            assert_eq!(outcome.output, "2\n");
            assert_eq!(
                outcome.errors,
                "complete: -o requires a non-empty string\n\
                 complete: -l requires a non-empty string\n\
                 complete: -s requires a non-empty string\n"
            );
        }

        /// Verifies: REQ-SHELL-261. Technique: decision-table. Oracle: specification.
        #[test]
        fn files_cannot_be_both_refused_and_forced() {
            let outcome = ran(
                "complete -c g2c_files -f -F; echo $status; complete -c g2c_files -x -F; \
                 complete -c g2c_files -F -f -x; complete -f -F g2c_one g2c_two; echo $status",
            );
            assert_eq!(outcome.output, "2\n2\n");
            assert_eq!(
                outcome.errors,
                "complete: invalid option combination, '--no-files' and '--force-files'\n\
                 complete: invalid option combination, '--exclusive' and '--force-files'\n\
                 complete: invalid option combination, '--exclusive' and '--force-files'\n\
                 complete: invalid option combination, '--no-files' and '--force-files'\n"
            );
        }

        /// Verifies: REQ-SHELL-261. Technique: partition. Oracle: specification.
        #[test]
        fn more_than_one_word_left_over_is_refused() {
            let outcome = ran(
                "complete g2c_banana bar; echo $status; complete -C 'a' b; echo $status; \
                 complete -c x -c y z; echo $status",
            );
            assert_eq!(outcome.output, "2\n2\n2\n");
            assert!(
                outcome.errors.starts_with("complete: too many arguments\n"),
                "{}",
                outcome.errors
            );
        }

        /// Verifies: REQ-SHELL-261. Technique: partition. Oracle: specification.
        #[test]
        fn conditions_and_arguments_that_do_not_parse_are_refused() {
            let outcome = ran(
                "complete -c g2c_bad -n 'echo )'; echo $status; complete -c g2c_bad -a '(echo'; echo $status; \
                 complete -e g2c_bad",
            );
            assert_eq!(outcome.output, "1\n1\n");
            assert!(
                outcome.errors.starts_with("complete: -n 'echo )'"),
                "{}",
                outcome.errors
            );
            assert!(
                outcome
                    .errors
                    .contains("complete: (echo: contains a syntax error\n"),
                "{}",
                outcome.errors
            );
        }

        /// Verifies: REQ-SHELL-261. Technique: partition. Oracle: specification.
        #[test]
        fn unknown_options_and_missing_arguments_are_refused() {
            let outcome = ran(
                "complete --bogus; echo $status; complete -c; echo $status; \
                 complete --erase=x; echo $status; complete --color=sometimes; echo $status",
            );
            assert_eq!(outcome.output, "2\n2\n2\n2\n");
            assert!(
                outcome
                    .errors
                    .starts_with("complete: --bogus: unknown option\n")
            );
            assert!(
                outcome
                    .errors
                    .contains("complete: -c: option requires an argument\n")
            );
            assert!(
                outcome
                    .errors
                    .contains("complete: --erase=x: option does not take an argument\n")
            );
        }

        /// Verifies: REQ-SHELL-343. Technique: partition. Oracle: specification.
        #[test]
        fn complete_help_asks_the_help_printer_for_complete() {
            let outcome = ran(
                "function __fish_print_help; echo help for $argv; end; complete --help; \
             set -l answered $status; functions -e __fish_print_help; echo $answered",
            );
            assert_eq!(outcome.output, "help for complete\n0\n");
        }
    }
}
