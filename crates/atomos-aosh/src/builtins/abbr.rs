// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/abbr.rs`; its action one enumeration,
//! its errors typed without `unwrap`, `expect` or `panic!`, the message
//! catalogue's look-up cut, its names by atomos's rules and its tests added.
//!
//! The `abbr` builtin: adds, shows, lists, renames, queries and erases
//! the abbreviations the command line expands (`doc_src/cmds/abbr.rst`).

use atomos_aosh_common::{EscapeFlags, EscapeStringStyle, escape, escape_string, help_section};
use atomos_aosh_pcre2::utf32::{Regex, RegexBuilder};
use atomos_aosh_widestring::bytes2wcstring;

use super::prelude::*;
use crate::{
    abbrs::{self, Abbreviation, Position},
    builtins::Error,
    common::valid_func_name,
    env::{EnvMode, EnvStackSetResult},
    error_format, error_text,
    highlight::highlight_and_colourise,
    parser::ParserEnvSetMode,
    re::{regex_make_anchored, to_boxed_chars},
};

/// The message for an empty name.
const NAME_CANNOT_BE_EMPTY: &wstr = L!("Name cannot be empty");

/// The message for a name with white space.
const ABBR_CANNOT_HAVE_SPACES: &wstr = L!("Abbreviation '%s' cannot have spaces in the word");

/// The command's name, in its messages.
const CMD: &wstr = L!("abbr");

/// The message for an option that needs `--add`.
const OPTION_REQUIRES_ARG: &wstr = L!("%s option requires %s");

/// Wgetopt's answer for an argument that is no option (the leading `-` of
/// the short options asks for them in order).
const NON_OPTION_ARGUMENT: char = '\x01';
/// The short stand-in of `--set-cursor`.
const SET_CURSOR_SHORT: char = '\x02';
/// The short stand-in of `--rename`.
const RENAME_SHORT: char = '\x03';

/// The short options of `abbr`. The leading '-' causes wgetopter to return
/// arguments in order, instead of permuting them. We need this behaviour for
/// compatibility with pre-builtin abbreviations where options could be given
/// literally, for example `abbr e emacs -nw`.
const SHORT_OPTIONS: &wstr = L!("-ac:f:r:seqgUh");

/// The long options of `abbr`.
const LONG_OPTIONS: &[WOption] = &[
    wopt(L!("add"), ArgType::NoArgument, 'a'),
    wopt(L!("command"), ArgType::RequiredArgument, 'c'),
    wopt(L!("position"), ArgType::RequiredArgument, 'p'),
    wopt(L!("regex"), ArgType::RequiredArgument, 'r'),
    wopt(
        L!("set-cursor"),
        ArgType::OptionalArgument,
        SET_CURSOR_SHORT,
    ),
    wopt(L!("description"), ArgType::OptionalArgument, 'd'),
    wopt(L!("function"), ArgType::RequiredArgument, 'f'),
    wopt(L!("rename"), ArgType::NoArgument, RENAME_SHORT),
    wopt(L!("erase"), ArgType::NoArgument, 'e'),
    wopt(L!("query"), ArgType::NoArgument, 'q'),
    wopt(L!("show"), ArgType::NoArgument, 's'),
    wopt(L!("list"), ArgType::NoArgument, 'l'),
    wopt(L!("global"), ArgType::NoArgument, 'g'),
    wopt(L!("universal"), ArgType::NoArgument, 'U'),
    wopt(L!("help"), ArgType::NoArgument, 'h'),
    wopt(L!("color"), ArgType::RequiredArgument, COLOUR_OPTION_CHAR),
];

/// What `abbr` is asked to do; one at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Action {
    Add,
    Rename,
    Show,
    List,
    Erase,
    Query,
}

impl Action {
    /// The word an action's option is named with.
    fn word(self) -> &'static wstr {
        match self {
            Self::Add => L!("add"),
            Self::Rename => L!("rename"),
            Self::Show => L!("show"),
            Self::List => L!("list"),
            Self::Erase => L!("erase"),
            Self::Query => L!("query"),
        }
    }
}

/// The options of `abbr`, as given.
#[derive(Debug, Default)]
struct Options {
    actions: Vec<Action>,
    function: Option<WString>,
    regex_pattern: Option<WString>,
    commands: Vec<WString>,
    position: Option<Position>,
    set_cursor_marker: Option<WString>,
    args: Vec<WString>,
    colour: Colour,
    description: Option<WString>,
}

impl Options {
    /// Whether an action other than `--add` was given: then every argument
    /// is read for options, where `--add`'s expansion stops the reading.
    fn other_than_add(&self) -> bool {
        self.actions.iter().any(|action| *action != Action::Add)
    }

    /// The one action asked, or what refuses the options: two actions, or
    /// an option only `--add` takes. Without an action, it is `--add` where
    /// there are arguments and `--show` where there are none.
    fn validate(&mut self) -> Result<Action, Error<'_>> {
        self.actions.sort_unstable();
        self.actions.dedup();
        let action = match self.actions.as_slice() {
            [] if self.args.is_empty() => Action::Show,
            [] => Action::Add,
            [action] => *action,
            actions => {
                let words: Vec<&wstr> = actions.iter().map(|action| action.word()).collect();
                return Err(error_format!(
                    "Cannot combine options %s",
                    join(&words, L!(", "))
                ));
            }
        };
        if action != Action::Add {
            for (given, option) in [
                (self.position.is_some(), "--position"),
                (self.regex_pattern.is_some(), "--regex"),
                (self.function.is_some(), "--function"),
                (self.set_cursor_marker.is_some(), "--set-cursor"),
            ] {
                if given {
                    return Err(error_format!(OPTION_REQUIRES_ARG, option, "--add"));
                }
            }
        }
        if self
            .set_cursor_marker
            .as_ref()
            .is_some_and(WString::is_empty)
        {
            return Err(error_text!("--set-cursor argument cannot be empty"));
        }
        Ok(action)
    }
}

/// The words of `list` with `separator` between each two.
fn join(list: &[&wstr], separator: &wstr) -> WString {
    let mut result = WString::new();
    for (index, word) in list.iter().enumerate() {
        if index > 0 {
            result.push_utfstr(separator);
        }
        result.push_utfstr(word);
    }
    result
}

/// Prints the abbreviations in a fish-script friendly way, an `abbr -a`
/// command each, highlighted where `--color` asks.
fn abbr_show(opts: &Options, streams: &mut IoStreams, parser: &mut Parser) {
    let style = EscapeStringStyle::Script(EscapeFlags::default());

    abbrs::with_abbrs(|abbrs| {
        let mut result = WString::new();
        for abbr in abbrs.list() {
            result.clear();
            let mut add_arg = |arg: &wstr| {
                if !result.is_empty() && !result.ends_with("=") {
                    result.push_str(" ");
                }
                result.push_utfstr(arg);
            };

            add_arg(L!("abbr -a"));
            if abbr.is_regex() {
                add_arg(L!("--regex"));
                add_arg(&escape_string(&abbr.key, style));
            }
            if abbr.position != Position::Command {
                add_arg(L!("--position"));
                add_arg(L!("anywhere"));
            }
            if let Some(ref set_cursor_marker) = abbr.set_cursor_marker {
                add_arg(L!("--set-cursor="));
                add_arg(&escape_string(set_cursor_marker, style));
            }
            if let Some(ref description) = abbr.description {
                add_arg(L!("--description="));
                add_arg(&escape_string(description, style));
            }
            if abbr.replacement_is_function {
                add_arg(L!("--function"));
                add_arg(&escape_string(&abbr.replacement, style));
            }
            for cmd in &abbr.commands {
                add_arg(L!("--command"));
                add_arg(&escape_string(cmd, style));
            }
            add_arg(L!("--"));
            // Literal abbreviations have the name and key as the same.
            // Regex abbreviations have a pattern separate from the name.
            add_arg(&escape_string(&abbr.name, style));
            if !abbr.replacement_is_function {
                add_arg(&escape_string(&abbr.replacement, style));
            }
            if abbr.from_universal {
                add_arg(&sprintf!(
                    "# imported from a universal variable, see `help %s`",
                    help_section!("cmds/abbr")
                ));
            }
            result.push('\n');
            if opts.colour.enabled(streams) {
                streams.out.append(&bytes2wcstring(&highlight_and_colourise(
                    &result,
                    &mut parser.context(),
                )));
            } else {
                streams.out.append(&result);
            }
        }
    });
}

/// Prints the names of the abbreviations, a line each.
fn abbr_list(opts: &Options, streams: &mut IoStreams) -> BuiltinResult {
    let subcmd = L!("--list");
    if let Some(argument) = opts.args.first() {
        error_format!("Unexpected argument -- '%s'", argument)
            .subcmd(CMD, subcmd)
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }
    abbrs::with_abbrs(|abbrs| {
        for abbr in abbrs.list() {
            streams.out.appendln(&abbr.name);
        }
    });

    Ok(SUCCESS)
}

/// Renames an abbreviation of the given commands, refusing a name another
/// of them holds.
fn abbr_rename(opts: &Options, streams: &mut IoStreams) -> BuiltinResult {
    let subcmd = L!("--rename");

    let [old_name, new_name] = opts.args.as_slice() else {
        error_text!("Requires exactly two arguments")
            .subcmd(CMD, subcmd)
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    };
    if old_name.is_empty() || new_name.is_empty() {
        error_text!(NAME_CANNOT_BE_EMPTY)
            .subcmd(CMD, subcmd)
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }

    if contains_whitespace(new_name) {
        error_format!(ABBR_CANNOT_HAVE_SPACES, new_name)
            .subcmd(CMD, subcmd)
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }
    abbrs::with_abbrs_mut(|abbrs| -> BuiltinResult {
        let held = |name: &WString| {
            abbrs
                .list()
                .iter()
                .any(|abbr| abbr.name == *name && abbr.commands == opts.commands)
        };
        if !held(old_name) {
            error_format!(
                "No abbreviation named %s with the specified command restrictions",
                old_name,
            )
            .subcmd(CMD, subcmd)
            .finish(streams);
            return Err(STATUS_CMD_ERROR);
        }
        if held(new_name) {
            if opts.commands.is_empty() {
                error_format!(
                    "Abbreviation %s already exists, cannot rename %s",
                    new_name,
                    old_name,
                )
                .subcmd(CMD, subcmd)
                .finish(streams);
            } else {
                let style = EscapeStringStyle::Script(EscapeFlags::default());
                let commands: Vec<WString> = opts
                    .commands
                    .iter()
                    .map(|command| escape_string(command, style))
                    .collect();
                let commands: Vec<&wstr> = commands.iter().map(WString::as_utfstr).collect();
                error_format!(
                    "Abbreviation %s already exists for commands %s, cannot rename %s",
                    new_name,
                    join(&commands, L!(", ")),
                    old_name,
                )
                .subcmd(CMD, subcmd)
                .finish(streams);
            }

            return Err(STATUS_INVALID_ARGS);
        }

        abbrs.rename(old_name, new_name, &opts.commands);
        Ok(SUCCESS)
    })
}

/// Whether `text` holds white space.
fn contains_whitespace(text: &wstr) -> bool {
    text.chars().any(char::is_whitespace)
}

/// Succeeds where any of the arguments names an abbreviation.
fn abbr_query(opts: &Options) -> BuiltinResult {
    let any = abbrs::with_abbrs(|abbrs| opts.args.iter().any(|arg| abbrs.has_name(arg)));
    if any {
        Ok(SUCCESS)
    } else {
        Err(STATUS_CMD_ERROR)
    }
}

/// The lines under a pattern's compile error that show the pattern and
/// point at the character before `offset`, where pcre2 found the fault.
fn pointer(pattern: &wstr, offset: usize) -> WString {
    // TODO: This is misaligned if `regex_pattern` contains characters which are not
    // exactly 1 terminal cell wide or not on a single line.
    let mut marker = " ".repeat(offset.saturating_sub(1));
    marker.push('^');
    sprintf!("\n%s: %s\n%s: %s", CMD, pattern, CMD, marker)
}

/// Compiles an abbreviation's pattern, saying why where it cannot: the
/// pattern compiled is the one shown, so that the caret points into it.
fn compiled(
    builder: &RegexBuilder,
    pattern: &wstr,
    streams: &mut IoStreams,
) -> Result<Regex, ErrorCode> {
    builder.build(to_boxed_chars(pattern)).map_err(|error| {
        let mut message = error_format!(Error::REGEX_COMPILE, error.error_message());
        let pointed = error
            .offset()
            .map_or_else(WString::new, |offset| pointer(pattern, offset));
        message.append_assign_to_message(&pointed);
        message.cmd(CMD).finish(streams);
        STATUS_INVALID_ARGS
    })
}

/// Adds an abbreviation: a name, and its expansion or its function, as the
/// options say.
fn abbr_add(opts: Options, streams: &mut IoStreams) -> BuiltinResult {
    let subcmd = L!("--add");

    if opts.args.len() < 2 && opts.function.is_none() {
        error_text!("Requires at least two arguments")
            .subcmd(CMD, subcmd)
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }

    let args_len = opts.args.len();
    let mut args = opts.args.into_iter();
    let Some(name) = args.next().filter(|name| !name.is_empty()) else {
        error_text!(NAME_CANNOT_BE_EMPTY)
            .subcmd(CMD, subcmd)
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    };
    if contains_whitespace(&name) {
        error_format!(ABBR_CANNOT_HAVE_SPACES, name)
            .subcmd(CMD, subcmd)
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }

    let (key, regex) = if let Some(regex_pattern) = opts.regex_pattern {
        // Compile the regex as given; if that succeeds then wrap it in our ^$ so it matches the
        // entire token.
        // We have historically disabled the "(*UTF)" sequence.
        let mut builder = RegexBuilder::new();
        builder.caseless(false).block_utf_pattern_directive(true);
        compiled(&builder, &regex_pattern, streams)?;
        // A pattern that compiles alone may not once anchored (a comment of
        // extended syntax runs over the anchor's end): that is refused alike,
        // showing the anchored pattern the fault is in.
        let anchored = compiled(&builder, &regex_make_anchored(&regex_pattern), streams)?;
        (regex_pattern, Some(Box::new(anchored)))
    } else {
        // The name plays double-duty as the token to replace.
        (name.clone(), None)
    };

    if opts.function.is_some() && args_len > 1 {
        error_text!(Error::TOO_MANY_ARGUMENTS)
            .cmd(CMD)
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }
    let replacement = if let Some(ref function) = opts.function {
        // Abbreviation function names disallow spaces.
        // This is to prevent accidental usage of e.g. `--function 'string replace'`
        if !valid_func_name(function) || contains_whitespace(function) {
            error_format!("Invalid function name: %s", function)
                .cmd(CMD)
                .finish(streams);
            return Err(STATUS_INVALID_ARGS);
        }
        function.clone()
    } else {
        let words: Vec<WString> = args.collect();
        let words: Vec<&wstr> = words.iter().map(WString::as_utfstr).collect();
        join(&words, L!(" "))
    };

    // If it is valid for a command, the abbr can't be in command-position.
    let position = opts.position.unwrap_or(if opts.commands.is_empty() {
        Position::Command
    } else {
        Position::Anywhere
    });
    if !opts.commands.is_empty() && position == Position::Command {
        error_text!("--command cannot be combined with --position=command")
            .cmd(CMD)
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }

    // Note historically we have allowed overwriting existing abbreviations.
    abbrs::with_abbrs_mut(|abbrs| {
        abbrs.add(Abbreviation {
            name,
            key,
            regex,
            replacement,
            replacement_is_function: opts.function.is_some(),
            position,
            set_cursor_marker: opts.set_cursor_marker,
            from_universal: false,
            commands: opts.commands,
            description: opts.description,
        });
    });

    Ok(SUCCESS)
}

/// Erases the named abbreviations, and the universal variables older
/// versions kept them in.
fn abbr_erase(opts: &Options, parser: &mut Parser) -> BuiltinResult {
    if opts.args.is_empty() {
        // This has historically been a silent failure.
        return Err(STATUS_CMD_ERROR);
    }

    // Erase each. If any is not found, return NotFound which is historical.
    abbrs::with_abbrs_mut(|abbrs| -> BuiltinResult {
        let mut result: BuiltinResult = Ok(SUCCESS);
        for arg in &opts.args {
            if !abbrs.erase(arg, &opts.commands) {
                result = EnvStackSetResult::NotFound.into();
            }
            // Erase the old uvar - this makes `abbr -e` work.
            // The escaped name is never empty: `escape` quotes an empty one.
            if opts.commands.is_empty() {
                let var_name = L!("_fish_abbr_").to_owned() + escape(arg).as_utfstr();
                let removed =
                    parser.remove_var(&var_name, ParserEnvSetMode::new(EnvMode::UNIVERSAL));
                if removed == EnvStackSetResult::Ok {
                    result = Ok(SUCCESS);
                }
            }
        }
        result
    })
}

/// Reads `--position`'s word, refusing a second position or a word that
/// names none.
fn position(
    given: Option<Position>,
    word: &wstr,
    streams: &mut IoStreams,
) -> Result<Position, ErrorCode> {
    if given.is_some() {
        error_text!("Cannot specify multiple positions")
            .cmd(CMD)
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }
    if word == "command" {
        return Ok(Position::Command);
    }
    if word == "anywhere" {
        return Ok(Position::Anywhere);
    }
    error_format!("Invalid position '%s'", word)
        .append_to_message('\n')
        .append_to_message(&sprintf!(
            "Position must be one of: %s",
            "command, anywhere"
        ))
        .cmd(CMD)
        .finish(streams);
    Err(STATUS_INVALID_ARGS)
}

/// Reads the options of `abbr`. The arguments after the second that is no
/// option belong to `--add`'s expansion, unless another action was given.
fn parse_options(
    opts: &mut Options,
    parser: &mut Parser,
    streams: &mut IoStreams,
    argv: &mut [&wstr],
) -> Result<Option<usize>, ErrorCode> {
    let argv_read: Vec<&wstr> = argv.to_vec();
    let cmd = argv_read[0];
    let mut w = WGetopter::new(SHORT_OPTIONS, LONG_OPTIONS, argv);
    while let Some(c) = w.next_opt() {
        // A required argument is always there: wgetopt answers ':' without one.
        let required = w.woptarg.unwrap_or_default();
        match c {
            NON_OPTION_ARGUMENT => {
                // If --add is specified (or implied by specifying no other commands), all
                // unrecognized options after the *second* non-option argument are considered part
                // of the abbreviation expansion itself, rather than options to the abbr command.
                // For example, `abbr e emacs -nw` works, because `-nw` occurs after the second
                // non-option, and --add is implied.
                opts.args.push(required.to_owned());
                if opts.args.len() >= 2 && !opts.other_than_add() {
                    break;
                }
            }
            'a' => opts.actions.push(Action::Add),
            'c' => opts.commands.push(required.to_owned()),
            'p' => opts.position = Some(position(opts.position, required, streams)?),
            'r' => {
                if opts.regex_pattern.is_some() {
                    error_text!("Cannot specify multiple regex patterns")
                        .cmd(CMD)
                        .finish(streams);
                    return Err(STATUS_INVALID_ARGS);
                }
                opts.regex_pattern = Some(required.to_owned());
            }
            'd' => opts.description = w.woptarg.map(ToOwned::to_owned),
            SET_CURSOR_SHORT => {
                if opts.set_cursor_marker.is_some() {
                    error_text!("Cannot specify multiple set-cursor options")
                        .cmd(CMD)
                        .finish(streams);
                    return Err(STATUS_INVALID_ARGS);
                }
                // The default set-cursor indicator is '%'.
                opts.set_cursor_marker = Some(w.woptarg.unwrap_or(L!("%")).to_owned());
            }
            'f' => opts.function = Some(required.to_owned()),
            RENAME_SHORT => opts.actions.push(Action::Rename),
            'e' => opts.actions.push(Action::Erase),
            'q' => opts.actions.push(Action::Query),
            's' => opts.actions.push(Action::Show),
            'l' => opts.actions.push(Action::List),
            // Kept for backwards compatibility but ignored.
            // This basically does nothing now.
            'g' => {}
            'U' => {
                // Kept and made ineffective, so we warn.
                error_format!(
                    "Warning: Option '%s' was removed and is now ignored",
                    argv_read[w.wopt_index - 1]
                )
                .cmd(CMD)
                .full_trailer(parser)
                .finish(streams);
            }
            'h' => {
                builtin_print_help(parser, streams, cmd);
                return Ok(None);
            }
            ':' => {
                builtin_missing_argument(
                    parser,
                    streams,
                    cmd,
                    None,
                    argv_read[w.wopt_index - 1],
                    true,
                );
                return Err(STATUS_INVALID_ARGS);
            }
            ';' => {
                builtin_unexpected_argument(
                    parser,
                    streams,
                    cmd,
                    argv_read[w.wopt_index - 1],
                    true,
                );
                return Err(STATUS_INVALID_ARGS);
            }
            COLOUR_OPTION_CHAR => {
                opts.colour = Colour::read(streams, cmd, required)?;
            }
            // An option `abbr` does not know: wgetopt gives no other answer.
            _ => {
                builtin_unknown_option(parser, streams, cmd, argv_read[w.wopt_index - 1], false);
                return Err(STATUS_INVALID_ARGS);
            }
        }
    }
    Ok(Some(w.wopt_index))
}

/// Runs `abbr`: the one action its options ask, or without one, `--add`
/// where there are arguments and `--show` where there are none.
///
/// # Errors
///
/// The status 2 for options that are refused, alone or together, and for
/// arguments an action refuses; 1 where a query finds nothing, an erasure
/// has no name, or a rename finds no abbreviation; 4 where an erasure
/// finds none.
pub fn abbr(parser: &mut Parser, streams: &mut IoStreams, argv: &mut [&wstr]) -> BuiltinResult {
    let argv_read: Vec<&wstr> = argv.to_vec();
    let cmd = argv_read[0];
    let mut opts = Options::default();
    let Some(optind) = parse_options(&mut opts, parser, streams, argv)? else {
        return Ok(SUCCESS);
    };

    opts.args
        .extend(argv_read[optind..].iter().map(|&arg| arg.to_owned()));

    let action = match opts.validate() {
        Ok(action) => action,
        Err(refusal) => {
            refusal.cmd(cmd).finish(streams);
            return Err(STATUS_INVALID_ARGS);
        }
    };

    match action {
        Action::Add => abbr_add(opts, streams),
        Action::Show => {
            abbr_show(&opts, streams, parser);
            Ok(SUCCESS)
        }
        Action::List => abbr_list(&opts, streams),
        Action::Rename => abbr_rename(&opts, streams),
        Action::Erase => abbr_erase(&opts, parser),
        Action::Query => abbr_query(&opts),
    }
}

#[cfg(test)]
mod tests {
    mod adding {
        use crate::builtins::tests::{Shell, ran};

        /// Verifies: REQ-SHELL-241, REQ-SHELL-242. Technique: partition. Oracle: specification.
        #[test]
        fn an_abbreviation_is_added_replaced_and_shown_as_its_command() {
            let outcome = ran(
                "abbr g2a_one alpha beta gamma; abbr | string match '*g2a_one*'; \
                 abbr g2a_one alpha beta gamma; abbr -s | string match '*g2a_one*'; \
                 abbr g2a_one delta; abbr --show | string match '*g2a_one*'; \
                 abbr '~g2a_two' '$xyz'; abbr | string match '*g2a_two*'; \
                 abbr -- --g2a_three xyz; abbr | string match '*g2a_three*'; \
                 abbr e_g2a emacs -nw; abbr | string match '*e_g2a*'; \
                 abbr -e -- g2a_one '~g2a_two' --g2a_three e_g2a",
            );
            assert_eq!(
                outcome.output,
                "abbr -a -- g2a_one 'alpha beta gamma'\n\
                 abbr -a -- g2a_one 'alpha beta gamma'\n\
                 abbr -a -- g2a_one delta\n\
                 abbr -a -- '~g2a_two' '$xyz'\n\
                 abbr -a -- --g2a_three xyz\n\
                 abbr -a -- e_g2a 'emacs -nw'\n"
            );
            assert_eq!((outcome.errors.as_str(), outcome.status), ("", 0));
        }

        /// Verifies: REQ-SHELL-241, REQ-SHELL-242. Technique: partition. Oracle: specification.
        #[test]
        fn each_option_of_an_addition_is_shown_back() {
            let outcome = ran("abbr --add g2a_regex --regex 'A[0-9]B' bar; \
                 abbr --add g2a_fn --position anywhere --function g2a_replace; \
                 abbr --add g2a_cursor --set-cursor 'foo % bar'; \
                 abbr --add g2a_marker --set-cursor=@ '@ x'; \
                 abbr --add g2a_described --description='a word' -- expanded; \
                 abbr --add g2a_undescribed --description -- expanded; \
                 abbr g2a_both 'general def'; abbr --command foo -c bar g2a_both 'command def'; \
                 abbr --add g2a_cmd --position command x; abbr --add g2a_any --position anywhere -g y; \
                 abbr --show | string match '*g2a_*'; \
                 abbr -e g2a_regex g2a_fn g2a_cursor g2a_marker g2a_described g2a_undescribed g2a_both g2a_cmd g2a_any; \
                 abbr -e -c foo -c bar g2a_both");
            assert_eq!(
                outcome.output,
                "abbr -a --regex 'A[0-9]B' -- g2a_regex bar\n\
                 abbr -a --position anywhere --function g2a_replace -- g2a_fn\n\
                 abbr -a --set-cursor='%' -- g2a_cursor 'foo % bar'\n\
                 abbr -a --set-cursor=@ -- g2a_marker '@ x'\n\
                 abbr -a --description='a word' -- g2a_described expanded\n\
                 abbr -a -- g2a_undescribed expanded\n\
                 abbr -a -- g2a_both 'general def'\n\
                 abbr -a --position anywhere --command foo --command bar -- g2a_both 'command def'\n\
                 abbr -a -- g2a_cmd x\n\
                 abbr -a --position anywhere -- g2a_any y\n"
            );
            assert_eq!(outcome.errors, "");
        }

        /// Verifies: REQ-SHELL-242. Technique: partition. Oracle: specification.
        #[test]
        fn an_abbreviation_from_a_universal_variable_says_so_when_shown() {
            let mut shell = Shell::new();
            crate::abbrs::with_abbrs_mut(|abbrs| {
                abbrs.add(crate::abbrs::Abbreviation::new(
                    crate::prelude::WString::from_str("g2a_cuckoo"),
                    crate::prelude::WString::from_str("g2a_cuckoo"),
                    crate::prelude::WString::from_str("somevalue"),
                    crate::abbrs::Position::Command,
                    true,
                ));
            });
            let outcome = shell.ran("abbr | string match '*g2a_cuckoo*'; abbr -e g2a_cuckoo");
            assert_eq!(
                outcome.output,
                "abbr -a -- g2a_cuckoo somevalue # imported from a universal variable, see `help cmds/abbr`\n"
            );
        }

        /// Verifies: REQ-SHELL-242. Technique: partition. Oracle: specification.
        #[test]
        fn shown_abbreviations_are_highlighted_only_where_colour_is_asked() {
            let outcome = ran(
                "set -l fish_color_command red; abbr g2a_lit 'echo hi'; abbr --show --color=always | string match '*g2a_lit*'; \
                 abbr --show --color=never | string match '*g2a_lit*'; abbr --show --color=auto | string match '*g2a_lit*'; \
                 abbr -e g2a_lit",
            );
            let lines: Vec<&str> = outcome.output.lines().collect();
            assert_eq!(lines.len(), 3, "{}", outcome.output);
            assert!(lines[0].contains('\u{1b}'), "{}", lines[0]);
            assert_eq!(lines[1], "abbr -a -- g2a_lit 'echo hi'");
            assert_eq!(lines[2], lines[1]);
            let outcome = ran("abbr --show --color=sometimes; echo $status");
            assert_eq!(outcome.output, "2\n");
            assert_eq!(
                outcome.errors,
                "abbr: Invalid value for '--color' option: 'sometimes'. Expected 'always', 'never', or 'auto'\n"
            );
        }
    }

    mod naming {
        use crate::builtins::tests::ran;

        /// Verifies: REQ-SHELL-243. Technique: partition. Oracle: specification.
        #[test]
        fn abbreviations_are_listed_queried_renamed_and_erased_by_name() {
            let outcome = ran("abbr g2a_four omega; abbr --list | string match 'g2a_*'; \
                 abbr -q g2a_banana; echo $status; abbr -q g2a_banana g2a_four; echo $status; \
                 abbr --rename g2a_four g2a_five; abbr --list | string match 'g2a_*'; \
                 abbr -e g2a_five; echo $status; abbr -e g2a_five; echo $status; abbr -e; echo $status; \
                 abbr --list | string match 'g2a_*'");
            assert_eq!(outcome.output, "g2a_four\n1\n0\ng2a_five\n0\n4\n1\n");
        }

        /// Verifies: REQ-SHELL-243. Technique: partition. Oracle: specification.
        #[test]
        fn erasing_removes_the_universal_variable_of_old_versions() {
            let outcome = ran(
                "set -U _fish_abbr_g2a_old value; abbr --erase g2a_old; echo $status; \
                 set -q _fish_abbr_g2a_old; echo $status; abbr --erase ''; echo $status",
            );
            assert_eq!(outcome.output, "0\n1\n4\n");
        }

        /// Verifies: REQ-SHELL-243. Technique: partition. Oracle: specification.
        #[test]
        fn abbreviations_of_commands_are_renamed_and_erased_apart_from_general_ones() {
            let outcome = ran(
                "abbr --command bar g2a_coexist 'bar command'; abbr g2a_coexist general; \
                 abbr --rename --command bar g2a_coexist g2a_coexist_2; \
                 abbr | string match '*g2a_coexist*'; \
                 abbr -e g2a_coexist; abbr -e --command bar g2a_coexist_2; abbr --list | string match 'g2a_*'",
            );
            assert_eq!(
                outcome.output,
                "abbr -a --position anywhere --command bar -- g2a_coexist_2 'bar command'\n\
                 abbr -a -- g2a_coexist general\n"
            );
        }

        /// Verifies: REQ-SHELL-244. Technique: partition. Oracle: specification.
        #[test]
        fn renames_that_cannot_be_made_are_refused() {
            let outcome = ran("abbr g2a_r1 omega11; abbr g2a_r2 omega12; \
                 abbr --rename g2a_r6 g2a_r; abbr --rename g2a_r1 'g h i'; abbr --rename g2a_r1; \
                 abbr --rename g2a_r1 a b; abbr --rename g2a_r1 g2a_r2; abbr --rename '' bar; abbr --rename foo ''; \
                 abbr g2a_s1 -c foo -c bar foo_1; abbr g2a_s2 -c foo -c bar foo_1; \
                 abbr --rename -c foo -c bar g2a_s1 g2a_s2; \
                 abbr --erase g2a_r1 g2a_r2; abbr --erase g2a_s1 g2a_s2 --command=foo --command=bar");
            assert_eq!(
                outcome.errors,
                "abbr --rename: No abbreviation named g2a_r6 with the specified command restrictions\n\
                 abbr --rename: Abbreviation 'g h i' cannot have spaces in the word\n\
                 abbr --rename: Requires exactly two arguments\n\
                 abbr --rename: Requires exactly two arguments\n\
                 abbr --rename: Abbreviation g2a_r2 already exists, cannot rename g2a_r1\n\
                 abbr --rename: Name cannot be empty\n\
                 abbr --rename: Name cannot be empty\n\
                 abbr --rename: Abbreviation g2a_s2 already exists for commands foo, bar, cannot rename g2a_s1\n"
            );
        }
    }

    mod refusing {
        use super::super::pointer;
        use crate::builtins::tests::ran;
        use crate::prelude::L;

        /// Verifies: REQ-SHELL-244. Technique: partition. Oracle: specification.
        #[test]
        fn malformed_additions_are_refused_with_status_two() {
            let outcome = ran(
                "abbr 'a b c' 'd e f'; echo $status; abbr --add grape --position nowhere juice; echo $status; \
                 abbr --add peach --function invalid/function/name; echo $status; \
                 abbr --add peach --function 'no space allowed'; echo $status; \
                 abbr --add bogus --position anywhere --position command stuff; echo $status; \
                 abbr --add --regex foo --function foo; echo $status; \
                 abbr --add foo; echo $status; abbr --add foo --function foobar extra; echo $status; \
                 abbr --add foo --command=foobar --position=command bar; echo $status; \
                 abbr --add --regex 'a.' --regex '.b' foo bar; echo $status; \
                 abbr --add --set-cursor=marker --set-cursor=marker; echo $status; \
                 abbr --add foo --set-cursor= foo; echo $status",
            );
            assert_eq!(outcome.output, "2\n".repeat(12));
            assert_eq!(
                outcome.errors,
                "abbr --add: Abbreviation 'a b c' cannot have spaces in the word\n\
                 abbr: Invalid position 'nowhere'\nPosition must be one of: command, anywhere\n\
                 abbr: Invalid function name: invalid/function/name\n\
                 abbr: Invalid function name: no space allowed\n\
                 abbr: Cannot specify multiple positions\n\
                 abbr --add: Name cannot be empty\n\
                 abbr --add: Requires at least two arguments\n\
                 abbr: too many arguments\n\
                 abbr: --command cannot be combined with --position=command\n\
                 abbr: Cannot specify multiple regex patterns\n\
                 abbr: Cannot specify multiple set-cursor options\n\
                 abbr: --set-cursor argument cannot be empty\n"
            );
        }

        /// Verifies: REQ-SHELL-244. Technique: partition. Oracle: specification.
        #[test]
        fn a_pattern_that_does_not_compile_alone_or_anchored_is_refused() {
            let outcome = ran("abbr --add g2a_utf --regex '(*UTF).*' bar; echo $status");
            assert_eq!(outcome.output, "2\n");
            assert_eq!(
                outcome.errors,
                "abbr: Regular expression compile error: using UTF is disabled by the application\n\
                 abbr: (*UTF).*\nabbr:      ^\n"
            );
            let outcome = ran(
                "abbr --add g2a_comment --regex '(?x)a#' bar; echo $status; abbr -q g2a_comment; echo $status",
            );
            assert_eq!(outcome.output, "2\n1\n");
            let lines: Vec<&str> = outcome.errors.lines().collect();
            assert_eq!(lines.len(), 3, "{}", outcome.errors);
            assert!(
                lines[0].starts_with("abbr: Regular expression compile error: "),
                "{}",
                outcome.errors
            );
            assert_eq!(lines[1], "abbr: ^(?:(?x)a#)$");
            let caret = lines[2].find('^').expect("a caret");
            assert!(
                lines[2].starts_with("abbr: ") && caret < lines[1].len(),
                "{}",
                outcome.errors
            );
        }

        /// Verifies: REQ-SHELL-244. Technique: boundary. Oracle: specification.
        #[test]
        fn the_caret_points_at_the_character_before_the_fault_s_offset() {
            assert_eq!(pointer(L!("ab"), 2).to_string(), "\nabbr: ab\nabbr:  ^");
            assert_eq!(pointer(L!("ab"), 0).to_string(), "\nabbr: ab\nabbr: ^");
        }

        /// Verifies: REQ-SHELL-244. Technique: decision-table. Oracle: specification.
        #[test]
        fn actions_that_cannot_go_together_or_options_only_add_takes_are_refused() {
            let outcome = ran(
                "abbr --add foo --rename foo fuu --show --list --erase foo --query foo; \
                 abbr --query banana --position anywhere; abbr --query banana --function foo; \
                 abbr --list --regex '.'; abbr --show --set-cursor=marker; abbr --list foo; \
                 abbr --query banana --function; abbr -x; abbr --add=x; echo $status",
            );
            let lines: Vec<&str> = outcome.errors.lines().collect();
            assert_eq!(
                lines[..6],
                [
                    "abbr: Cannot combine options add, rename, show, list, erase, query",
                    "abbr: --position option requires --add",
                    "abbr: --function option requires --add",
                    "abbr: --regex option requires --add",
                    "abbr: --set-cursor option requires --add",
                    "abbr --list: Unexpected argument -- 'foo'",
                ]
            );
            assert_eq!(lines[6], "abbr: --function: option requires an argument");
            assert!(
                outcome.errors.contains("abbr: -x: unknown option\n"),
                "{}",
                outcome.errors
            );
            assert!(
                outcome
                    .errors
                    .contains("abbr: --add=x: option does not take an argument\n"),
                "{}",
                outcome.errors
            );
            assert_eq!(outcome.output, "2\n");
        }

        /// Verifies: REQ-SHELL-345. Technique: partition. Oracle: specification.
        #[test]
        fn the_removed_universal_option_is_warned_of_and_ignored() {
            let outcome = ran("abbr -U; echo $status");
            assert_eq!(outcome.output, "0\n");
            assert!(
                outcome
                    .errors
                    .starts_with("abbr: Warning: Option '-U' was removed and is now ignored\n"),
                "{}",
                outcome.errors
            );
        }

        /// Verifies: REQ-SHELL-343. Technique: partition. Oracle: specification.
        #[test]
        fn abbr_help_asks_the_help_printer_for_abbr() {
            let outcome = ran(
                "function __fish_print_help; echo help for $argv; end; abbr --help; \
             set -l answered $status; functions -e __fish_print_help; echo $answered",
            );
            assert_eq!(outcome.output, "help for abbr\n0\n");
        }
    }
}
