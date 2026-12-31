// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/argparse.rs`; split by concern without
//! `unwrap`, its assertions given their reasons, the message catalogue's
//! look-up cut, its names by atomos's rules and its tests added.
//!
//! The `argparse` builtin: a script's or function's options, declared by
//! option specifications in a small language of their own, parsed from its
//! arguments into `_flag_` variables, `$argv` and `$argv_opts` of the
//! caller's scope (`doc_src/cmds/argparse.rst`). A module of its own, since
//! the specifications are a grammar of their own.

use std::collections::HashMap;

use super::prelude::*;
use crate::builtins::Error;
use crate::env::{EnvMode, EnvSetMode, EnvStack};
use crate::exec::exec_subshell;
use crate::parser::ParserEnvSetMode;
use crate::wutil::fish_iswalnum;
use crate::{error_format, error_text};

/// The start of the name of every variable an option sets.
const VAR_NAME_PREFIX: &wstr = L!("_flag_");

/// The refusal of arguments without the `--` that ends the specifications.
const MISSING_DOUBLE_HYPHEN_SEPARATOR: &wstr = L!("Missing -- separator");

/// The refusal of a specification, with the character it fails at.
const INVALID_OPT_SPEC: &wstr = L!("Invalid option spec '%s' at char '%c'");

/// The bounds of the counter that names long-only options to the option
/// reader, which needs a character for each: characters of the private use
/// area, the counter refused once it has passed the end.
const LONG_ONLY_FLAGS: std::ops::RangeInclusive<u32> = 0xE000..=0xF8FF;

/// One option, as its specification declares it, and what was seen of it.
#[derive(Default)]
struct OptionSpec<'args> {
    short_flag: char,
    long_flag: &'args wstr,
    validation_command: &'args wstr,
    vals: Vec<WString>,
    short_flag_valid: bool,
    delete: bool,
    arg_type: ArgType,
    accumulate_args: bool,
    num_seen: isize,
}

impl OptionSpec<'_> {
    /// The option's name in a refusal: its short flag where a person may
    /// use it, `/`, and its long flag where it has one.
    fn display_name(&self) -> WString {
        let mut name = WString::new();
        if self.short_flag_valid {
            name.push(self.short_flag);
        }
        if !self.long_flag.is_empty() {
            if self.short_flag_valid {
                name.push('/');
            }
            name.push_utfstr(self.long_flag);
        }
        name
    }

    fn new(s: char) -> Self {
        Self {
            short_flag: s,
            short_flag_valid: true,
            arg_type: ArgType::NoArgument,
            accumulate_args: true,
            ..Default::default()
        }
    }
}

/// What becomes of an option no specification declares.
#[derive(Debug, PartialEq, Default)]
enum UnknownHandling {
    #[default]
    Error,
    Ignore,
    Move,
}

/// What `argparse` was asked: its own options, the specifications, and
/// what the arguments held.
#[derive(Default)]
struct Options<'args> {
    unknown_handling: UnknownHandling,
    /// What `--unknown-arguments` gave, which implies `--move-unknown`
    /// unless `--ignore-unknown` was given.
    unknown_arguments: Option<ArgType>,
    strict_long_opts: bool,
    print_help: bool,
    stop_nonopt: bool,
    min_args: usize,
    max_args: usize,
    implicit_int_flag: char,
    name: WString,
    raw_exclusive_flags: Vec<&'args wstr>,
    args: Vec<Cow<'args, wstr>>,
    args_opts: Vec<Cow<'args, wstr>>,
    specifications: HashMap<char, OptionSpec<'args>>,
    long_to_short_flag: HashMap<WString, char>,
    exclusive_flag_sets: Vec<Vec<char>>,
}

impl Options<'_> {
    fn new() -> Self {
        Self {
            max_args: usize::MAX,
            ..Default::default()
        }
    }

    /// The argument an unknown option takes: what `--unknown-arguments`
    /// gave, an optional one where it was not given.
    fn unknown_arguments(&self) -> ArgType {
        self.unknown_arguments.unwrap_or(ArgType::OptionalArgument)
    }
}

const SHORT_OPTIONS: &wstr = L!("+hn:siuU:x:SN:X:");
const LONG_OPTIONS: &[WOption] = &[
    wopt(L!("stop-nonopt"), ArgType::NoArgument, 's'),
    wopt(L!("ignore-unknown"), ArgType::NoArgument, 'i'),
    wopt(L!("move-unknown"), ArgType::NoArgument, 'u'),
    wopt(L!("unknown-arguments"), ArgType::RequiredArgument, 'U'),
    wopt(L!("name"), ArgType::RequiredArgument, 'n'),
    wopt(L!("exclusive"), ArgType::RequiredArgument, 'x'),
    wopt(L!("strict-longopts"), ArgType::NoArgument, 'S'),
    wopt(L!("help"), ArgType::NoArgument, 'h'),
    wopt(L!("min-args"), ArgType::RequiredArgument, 'N'),
    wopt(L!("max-args"), ArgType::RequiredArgument, 'X'),
];

/// The pair of mutually exclusive options both seen, refused; every option
/// has a short flag (a long-only one a private one), so the sets hold
/// those alone.
fn check_for_mutually_exclusive_flags(opts: &Options, streams: &mut IoStreams) -> BuiltinResult {
    for opt_spec in opts
        .specifications
        .values()
        .filter(|spec| spec.num_seen != 0)
    {
        let sets = opts
            .exclusive_flag_sets
            .iter()
            .filter(|set| set.contains(&opt_spec.short_flag));
        for set in sets {
            let other_seen = set
                .iter()
                .filter_map(|flag| opts.specifications.get(flag))
                .find(|other| other.short_flag != opt_spec.short_flag && other.num_seen != 0);
            if let Some(other) = other_seen {
                // In a fixed order, whichever was seen first.
                let mut names = [opt_spec.display_name(), other.display_name()];
                names.sort();
                let [first, second] = names;
                error_format!(Error::COMBO_EXCLUSIVE, first, second)
                    .cmd(&opts.name)
                    .finish(streams);
                return Err(STATUS_INVALID_ARGS);
            }
        }
    }

    Ok(SUCCESS)
}

// This should be called after all the option specs have been parsed. At that point we have enough
// information to parse the values associated with any `--exclusive` flags.
fn parse_exclusive_args(opts: &mut Options, streams: &mut IoStreams) -> BuiltinResult {
    for raw_xflags in &opts.raw_exclusive_flags {
        let xflags: Vec<_> = raw_xflags.split(',').collect();
        if xflags.len() < 2 {
            error_format!("exclusive flag string '%s' is not valid", raw_xflags)
                .cmd(&opts.name)
                .finish(streams);
            return Err(STATUS_CMD_ERROR);
        }

        let exclusive_set: &mut Vec<char> = &mut vec![];
        for flag in xflags {
            if flag.char_count() == 1 && opts.specifications.contains_key(&flag.char_at(0)) {
                let short = flag.char_at(0);
                // It's a short flag.
                exclusive_set.push(short);
            } else if let Some(short_equiv) = opts.long_to_short_flag.get(flag) {
                // It's a long flag we store as its short flag equivalent.
                exclusive_set.push(*short_equiv);
            } else {
                error_format!("exclusive flag '%s' is not valid", flag)
                    .cmd(&opts.name)
                    .finish(streams);
                return Err(STATUS_CMD_ERROR);
            }
        }

        // Store the set of exclusive flags for use when parsing the supplied set of arguments.
        opts.exclusive_flag_sets.push(exclusive_set.clone());
    }
    Ok(SUCCESS)
}

fn parse_flag_modifiers<'args>(
    opts: &Options<'args>,
    opt_spec: &mut OptionSpec<'args>,
    option_spec: &wstr,
    opt_spec_str: &mut &'args wstr,
    streams: &mut IoStreams,
) -> bool {
    let mut s = *opt_spec_str;

    if opt_spec.short_flag == opts.implicit_int_flag
        && !s.is_empty()
        && s.char_at(0) != '!'
        && s.char_at(0) != '&'
    {
        error_format!(
            "Implicit int short flag '%c' does not allow modifiers like '%c'",
            opt_spec.short_flag,
            s.char_at(0)
        )
        .cmd(&opts.name)
        .finish(streams);
        return false;
    }

    if s.char_at(0) == '=' {
        s = s.slice_from(1);
        (opt_spec.arg_type, opt_spec.accumulate_args) = match s.char_at(0) {
            '?' => {
                s = s.slice_from(1);
                (ArgType::OptionalArgument, false)
            }
            '+' => {
                s = s.slice_from(1);
                (ArgType::RequiredArgument, true)
            }
            '*' => {
                s = s.slice_from(1);
                (ArgType::OptionalArgument, true)
            }
            _ => (ArgType::RequiredArgument, false),
        };
    }

    if s.char_at(0) == '&' {
        opt_spec.delete = true;
        s = s.slice_from(1);
    }

    if s.char_at(0) == '!' {
        if opt_spec.arg_type == ArgType::NoArgument {
            error_format!(INVALID_OPT_SPEC, option_spec, s.char_at(0))
                .cmd(&opts.name)
                .finish(streams);
        }
        s = s.slice_from(1);
        opt_spec.validation_command = s;
        // Move cursor to the end so we don't expect a long flag.
        s = s.slice_from(s.char_count());
    } else if !s.is_empty() {
        error_format!(INVALID_OPT_SPEC, option_spec, s.char_at(0))
            .cmd(&opts.name)
            .finish(streams);
        return false;
    }

    // Make sure we have some validation for implicit int flags.
    if opt_spec.short_flag == opts.implicit_int_flag && opt_spec.validation_command.is_empty() {
        opt_spec.validation_command = L!("_validate_int");
    }

    if opts.specifications.contains_key(&opt_spec.short_flag) {
        error_format!("Short flag '%c' already defined", opt_spec.short_flag)
            .cmd(&opts.name)
            .finish(streams);
        return false;
    }

    *opt_spec_str = s;
    true
}

/// The character that names the next long-only option to the option
/// reader. A counter past the private use area is refused once every
/// specification is read ([`collect_option_specs`]); the character it gives
/// until then is never read.
fn long_only_flag(counter: &mut u32) -> char {
    let flag = char::from_u32(*counter).unwrap_or(char::REPLACEMENT_CHARACTER);
    *counter += 1;
    flag
}

/// Parse the text following the short flag letter.
fn parse_option_spec_sep<'args>(
    opts: &mut Options<'args>,
    opt_spec: &mut OptionSpec<'args>,
    option_spec: &'args wstr,
    opt_spec_str: &mut &'args wstr,
    counter: &mut u32,
    streams: &mut IoStreams,
) -> bool {
    const IMPLICIT_INT_FLAG_ALREADY_DEFINED: &wstr = L!("Implicit int flag '%c' already defined");
    let mut s = *opt_spec_str;
    let mut i = 1usize;
    // C++ used -1 to check for # here, we instead adjust opt_spec_str to start one earlier
    if s.char_at(i - 1) == '#' {
        if s.char_at(i) != '-' {
            // Long-only!
            i -= 1;
            opt_spec.short_flag = long_only_flag(counter);
        }
        if opts.implicit_int_flag != '\0' {
            error_format!(IMPLICIT_INT_FLAG_ALREADY_DEFINED, opts.implicit_int_flag)
                .cmd(&opts.name)
                .finish(streams);
            return false;
        }
        opts.implicit_int_flag = opt_spec.short_flag;
        opt_spec.short_flag_valid = false;
        i += 1;
        *opt_spec_str = s.slice_from(i);
        return true;
    }

    match s.char_at(i) {
        '-' => {
            opt_spec.short_flag_valid = false;
            i += 1;
            if i == s.char_count() {
                error_format!(INVALID_OPT_SPEC, option_spec, s.char_at(i - 1))
                    .cmd(&opts.name)
                    .finish(streams);
                return false;
            }
        }
        '/' => {
            i += 1; // the struct is initialized assuming short_flag_valid should be true
            if i == s.char_count() {
                error_format!(INVALID_OPT_SPEC, option_spec, s.char_at(i - 1))
                    .cmd(&opts.name)
                    .finish(streams);
                return false;
            }
        }
        '#' => {
            if opts.implicit_int_flag != '\0' {
                error_format!(IMPLICIT_INT_FLAG_ALREADY_DEFINED, opts.implicit_int_flag)
                    .cmd(&opts.name)
                    .finish(streams);
                return false;
            }
            opts.implicit_int_flag = opt_spec.short_flag;
            opt_spec.arg_type = ArgType::RequiredArgument;
            opt_spec.accumulate_args = false;
            i += 1; // the struct is initialized assuming short_flag_valid should be true
        }
        '!' | '?' | '=' | '&' => {
            // Try to parse any other flag modifiers
            // parse_flag_modifiers assumes opt_spec_str starts where it should, not one earlier
            s = s.slice_from(i);
            i = 0;
            if !parse_flag_modifiers(opts, opt_spec, option_spec, &mut s, streams) {
                return false;
            }
        }
        _ => {
            // No short flag or separator, and no other modifiers, so this is a long only option.
            // Since getopt needs a wchar, we have a counter that we count up.
            opt_spec.short_flag_valid = false;
            if s.char_at(i - 1) != '/' {
                i -= 1;
            }
            opt_spec.short_flag = long_only_flag(counter);
        }
    }

    *opt_spec_str = s.slice_from(i);
    true
}

fn parse_option_spec<'args>(
    opts: &mut Options<'args>,
    option_spec: &'args wstr,
    counter: &mut u32,
    streams: &mut IoStreams,
) -> bool {
    if option_spec.is_empty() {
        error_text!("An option spec must have at least a short or a long flag")
            .cmd(&opts.name)
            .finish(streams);
        return false;
    }

    let mut s = option_spec;
    if !fish_iswalnum(s.char_at(0)) && s.char_at(0) != '#' && !(s.char_at(0) == '/' && s.len() > 1)
    {
        error_format!(
            "Short flag '%c' invalid, must be alphanum or '#'",
            s.char_at(0)
        )
        .cmd(&opts.name)
        .finish(streams);
        return false;
    }

    let mut opt_spec = OptionSpec::new(s.char_at(0));

    // Try parsing stuff after the short flag.
    if s.char_count() > 1
        && !parse_option_spec_sep(opts, &mut opt_spec, option_spec, &mut s, counter, streams)
    {
        return false;
    }

    // Collect any long flag name.
    if !s.is_empty() {
        let long_flag_char_count = s
            .chars()
            .take_while(|&c| c == '-' || c == '_' || fish_iswalnum(c))
            .count();

        if long_flag_char_count > 0 {
            opt_spec.long_flag = s.slice_to(long_flag_char_count);
            if opts.long_to_short_flag.contains_key(opt_spec.long_flag) {
                error_format!("Long flag '%s' already defined", opt_spec.long_flag)
                    .cmd(&opts.name)
                    .finish(streams);
                return false;
            }
        }
        s = s.slice_from(long_flag_char_count);
    }

    if !parse_flag_modifiers(opts, &mut opt_spec, option_spec, &mut s, streams) {
        return false;
    }

    // Record our long flag if we have one.
    if !opt_spec.long_flag.is_empty() {
        let ins = opts
            .long_to_short_flag
            .insert(WString::from(opt_spec.long_flag), opt_spec.short_flag);
        assert!(
            ins.is_none(),
            "a long flag defined twice was refused before it is recorded"
        );
    }

    // Record our option under its short flag.
    opts.specifications.insert(opt_spec.short_flag, opt_spec);

    true
}

fn collect_option_specs<'args>(
    opts: &mut Options<'args>,
    optind: &mut usize,
    argument_count: usize,
    args: &[&'args wstr],
    cmd: &wstr,
    streams: &mut IoStreams,
) -> BuiltinResult {
    // A counter to give short chars to long-only options because getopt needs that.
    // Luckily we have wgetopt so we can use wchars - this is one of the private use areas so we
    // have 6400 options available.
    let mut counter = *LONG_ONLY_FLAGS.start();

    loop {
        if *optind == argument_count {
            error_text!(MISSING_DOUBLE_HYPHEN_SEPARATOR)
                .cmd(cmd)
                .finish(streams);
            return Err(STATUS_INVALID_ARGS);
        }

        if "--" == args[*optind] {
            *optind += 1;
            break;
        }

        if !parse_option_spec(opts, args[*optind], &mut counter, streams) {
            return Err(STATUS_CMD_ERROR);
        }

        *optind += 1;
    }

    // Check for counter overreach once at the end because this is very unlikely to ever be reached.
    if counter > *LONG_ONLY_FLAGS.end() {
        error_text!("Too many long-only options")
            .cmd(cmd)
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }

    Ok(SUCCESS)
}

/// The count `text` gives `option` (`--min-args`, `--max-args`), or the
/// refusal of what is no count.
fn parse_count(
    text: &wstr,
    option: &str,
    cmd: &wstr,
    streams: &mut IoStreams,
) -> Result<usize, ErrorCode> {
    fish_wcstol(text)
        .ok()
        .and_then(|count| usize::try_from(count).ok())
        .ok_or_else(|| {
            error_format!("Invalid %s value '%s'", option, text)
                .cmd(cmd)
                .finish(streams);
            STATUS_INVALID_ARGS
        })
}

/// One of `argparse`'s own options, `option`, with its `value`, taken into
/// `opts`.
fn read_own_option<'args>(
    opts: &mut Options<'args>,
    option: char,
    value: Option<&'args wstr>,
    cmd: &wstr,
    streams: &mut IoStreams,
) -> Result<(), ErrorCode> {
    match (option, value) {
        ('n', Some(name)) => opts.name = name.to_owned(),
        ('s', _) => opts.stop_nonopt = true,
        ('i' | 'u', _) => {
            if opts.unknown_handling != UnknownHandling::Error {
                error_format!(Error::COMBO_EXCLUSIVE, "--ignore-unknown", "--move-unknown")
                    .cmd(cmd)
                    .finish(streams);
                return Err(STATUS_INVALID_ARGS);
            }
            opts.unknown_handling = if option == 'i' {
                UnknownHandling::Ignore
            } else {
                UnknownHandling::Move
            };
        }
        ('U', Some(kind)) => {
            opts.unknown_arguments = Some(if kind == "optional" {
                ArgType::OptionalArgument
            } else if kind == "required" {
                ArgType::RequiredArgument
            } else if kind == "none" {
                ArgType::NoArgument
            } else {
                error_format!("Invalid --unknown-arguments value '%s'", kind)
                    .cmd(cmd)
                    .finish(streams);
                return Err(STATUS_INVALID_ARGS);
            });
        }
        ('S', _) => opts.strict_long_opts = true,
        // The raw text: once every flag is defined, it is read into sets.
        ('x', Some(flags)) => opts.raw_exclusive_flags.push(flags),
        ('h', _) => opts.print_help = true,
        ('N', Some(count)) => opts.min_args = parse_count(count, "--min-args", cmd, streams)?,
        ('X', Some(count)) => opts.max_args = parse_count(count, "--max-args", cmd, streams)?,
        _ => unreachable!(
            "the option reader returns only the options SHORT_OPTIONS declares, each that \
             requires an argument with it"
        ),
    }
    Ok(())
}

fn parse_cmd_opts<'args>(
    opts: &mut Options<'args>,
    optind: &mut usize,
    argument_count: usize,
    args: &mut [&'args wstr],
    cmd: &wstr,
    parser: &Parser,
    streams: &mut IoStreams,
) -> BuiltinResult {
    let mut args_read = Vec::with_capacity(args.len());
    args_read.extend_from_slice(args);

    let mut w = WGetopter::new(SHORT_OPTIONS, LONG_OPTIONS, args);
    while let Some(c) = w.next_opt() {
        match c {
            ':' => {
                builtin_missing_argument(
                    parser,
                    streams,
                    cmd,
                    None,
                    args_read[w.wopt_index - 1],
                    /* print_hints */ false,
                );
                return Err(STATUS_INVALID_ARGS);
            }
            ';' => {
                builtin_unexpected_argument(
                    parser,
                    streams,
                    cmd,
                    args_read[w.wopt_index - 1],
                    /* print_hints */ false,
                );
                return Err(STATUS_INVALID_ARGS);
            }
            '?' => {
                builtin_unknown_option(parser, streams, cmd, args_read[w.wopt_index - 1], false);
                return Err(STATUS_INVALID_ARGS);
            }
            own => read_own_option(opts, own, w.woptarg, cmd, streams)?,
        }
    }

    // Imply --unknown-arguments implies --move-unknown, unless --ignore-unknown was given
    if opts.unknown_arguments.is_some() && opts.unknown_handling == UnknownHandling::Error {
        opts.unknown_handling = UnknownHandling::Move;
    }

    if opts.print_help {
        return Ok(SUCCESS);
    }

    if "--" == args_read[w.wopt_index - 1] {
        w.wopt_index -= 1;
    }

    if argument_count == w.wopt_index {
        // The user didn't specify any option specs.
        error_text!(MISSING_DOUBLE_HYPHEN_SEPARATOR)
            .cmd(cmd)
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }

    if opts.name.is_empty() {
        // If no name has been given, we default to the function name.
        // If any error happens, the backtrace will show which argparse it was.
        opts.name = parser
            .get_function_name(1)
            .unwrap_or_else(|| L!("argparse").to_owned());
    }

    *optind = w.wopt_index;
    collect_option_specs(opts, optind, argument_count, args, cmd, streams)
}

fn populate_option_strings<'args>(
    opts: &Options<'args>,
    short_options: &mut WString,
    long_options: &mut Vec<WOption<'args>>,
) {
    for opt_spec in opts.specifications.values() {
        if opt_spec.short_flag_valid {
            short_options.push(opt_spec.short_flag);
        }

        if opt_spec.short_flag_valid {
            match opt_spec.arg_type {
                ArgType::OptionalArgument => short_options.push_str("::"),
                ArgType::RequiredArgument => short_options.push_str(":"),
                ArgType::NoArgument => {}
            }
        }

        if !opt_spec.long_flag.is_empty() {
            long_options.push(wopt(
                opt_spec.long_flag,
                opt_spec.arg_type,
                opt_spec.short_flag,
            ));
        }
    }
}

fn validate_arg<'opts>(
    parser: &mut Parser,
    opts_name: &wstr,
    opt_spec: &mut OptionSpec<'opts>,
    is_long_flag: bool,
    woptarg: &'opts wstr,
    streams: &mut IoStreams,
) -> BuiltinResult {
    // Obviously if there is no arg validation command we assume the arg is okay.
    if opt_spec.validation_command.is_empty() {
        return Ok(SUCCESS);
    }

    parser.vars().push(true /* new_scope */);

    parser.set_one(
        L!("_argparse_cmd"),
        ParserEnvSetMode::new(EnvMode::LOCAL_EXPORTED),
        opts_name.to_owned(),
    );
    let flag_name = WString::from(VAR_NAME_PREFIX) + "name";
    if is_long_flag {
        parser.set_one(
            &flag_name,
            ParserEnvSetMode::new(EnvMode::LOCAL_EXPORTED),
            opt_spec.long_flag.to_owned(),
        );
    } else {
        parser.set_one(
            &flag_name,
            ParserEnvSetMode::new(EnvMode::LOCAL_EXPORTED),
            WString::from_chars(vec![opt_spec.short_flag]),
        );
    }
    parser.set_one(
        &(WString::from(VAR_NAME_PREFIX) + "value"),
        ParserEnvSetMode::new(EnvMode::LOCAL_EXPORTED),
        woptarg.to_owned(),
    );

    let mut cmd_output = Vec::new();

    let retval = exec_subshell(
        opt_spec.validation_command,
        parser,
        Some(&mut cmd_output),
        false,
    );

    for output in cmd_output {
        streams.error.appendln(&output);
    }
    parser.vars().pop(parser.is_repainting());
    retval.map(|()| SUCCESS)
}

/// The integer `value`, given as an implicit integer flag, validated and
/// stored as that flag's, `opt_spec`'s, last value.
fn validate_and_store_implicit_int<'args>(
    parser: &mut Parser,
    name: &wstr,
    opt_spec: &mut OptionSpec<'args>,
    value: &'args wstr,
    w: &mut WGetopter,
    is_long_flag: bool,
    streams: &mut IoStreams,
) -> BuiltinResult {
    if opt_spec.delete {
        // The last of w.argv_opts is the -<number> itself.
        w.argv_opts.pop();
    }
    validate_arg(parser, name, opt_spec, is_long_flag, value, streams)?;

    // A valid integer: stored.
    opt_spec.vals.clear();
    opt_spec.vals.push(value.into());
    opt_spec.num_seen += 1;
    w.remaining_text = L!("");

    Ok(SUCCESS)
}

/// Delete the most recently matched flag, `is_long_flag` should be true if the flag was given with a
/// long flag name (even if it was given with a single - and not two). The returned value is the
/// deleted flag and its value (unless the value was given as a separate argument)
fn delete_flag<'args>(w: &mut WGetopter<'_, 'args, '_>, is_long_flag: bool) -> Cow<'args, wstr> {
    // Does the option have a value that was a separate argument to the option name itself? (e.g.
    // w.argv_opts ends in --<long_flag> <value> or -<other-short-options>...<short_flag> <value>)
    let separate_value = w
        .woptarg
        .zip(w.argv_opts.last())
        .is_some_and(|(value, last)| value == *last);
    if separate_value {
        // Remove the value
        w.argv_opts.pop();
        assert!(
            w.remaining_text.is_empty(),
            "no short option stands between a flag and its separate value"
        );
    }

    // Remove the last option (we may have to put part of it back if it had other short options in
    // it)
    let opt_arg = w.argv_opts.pop().unwrap_or_default();
    assert!(
        opt_arg.starts_with("-"),
        "the option reader recorded the flag it returned in argv_opts"
    );

    if is_long_flag {
        // opt_arg will be of form --<long-flag>, except there may only be one -, and <long-flag>
        // may be abbreviated
        assert!(
            w.remaining_text.is_empty(),
            "a long flag has no short options after it"
        );
        // There will be no short options, so we're done
        return opt_arg;
    }

    // Otherwise, it's a short option so opt_arg will be of form:
    //    -<previous-short-ops>...<short-flag><more-short-ops>...
    //    -<previous-short-ops>...<short-flag><value>, or
    //    -<previous-short-ops>...<short-flag>
    let more_opts = w.remaining_text;
    let value = if separate_value {
        L!("")
    } else {
        w.woptarg.unwrap_or_default()
    };
    assert!(
        (more_opts.is_empty() || value.is_empty())
            && opt_arg.ends_with(more_opts)
            && opt_arg.ends_with(value),
        "a short flag's group ends in its value or in further options, never both"
    );

    // The length of <previous-short-ops>... (the -2 is for the '-' and <short-flag>)
    let previous_opts = opt_arg.len() - (more_opts.len() + value.len()) - 2;

    if previous_opts == 0 && more_opts.is_empty() {
        // opt_arg will be of form -<short-flag> or -<short-flag><value>
        // (i.e. there are no other options that we need to add back to w.argv_opts)
        return opt_arg;
    }

    // Set opt_arg_with to be opt_arg minus the <previous-short-ops>... (i.e. -<short-flag><value>)
    // (the +1 is to skip over the leading '-', and the +2 make it a one character slice)
    let opt_arg_with = L!("-").to_owned() + &opt_arg[previous_opts + 1..previous_opts + 2] + value;

    // Set opt_arg_without to to be opt_arg minus <short-flag><value> (i.e.
    // -<previous-short-opts>...<more-short-opts>). (the +1 is to skip over the leading '-')
    let opt_arg_without = opt_arg[..=previous_opts].to_owned() + more_opts;

    // Put the version without <short-flag> back, and return the version with it
    w.argv_opts.push(opt_arg_without.into());
    Cow::Owned(opt_arg_with)
}

/// A declared flag, `opt_spec`, seen: its value validated and stored as its
/// specification says.
fn handle_flag<'args>(
    parser: &mut Parser,
    name: &wstr,
    opt_spec: &mut OptionSpec<'args>,
    is_long_flag: bool,
    w: &mut WGetopter<'_, 'args, '_>,
    streams: &mut IoStreams,
) -> BuiltinResult {
    if opt_spec.delete {
        delete_flag(w, is_long_flag);
    }

    opt_spec.num_seen += 1;
    if opt_spec.arg_type == ArgType::NoArgument {
        // It's a boolean flag. Save the flag we saw since it might be useful to know if the
        // short or long flag was given.
        assert!(
            opt_spec.accumulate_args && w.woptarg.is_none(),
            "a flag without an argument keeps every time it is seen, and has no value"
        );
        let s = if is_long_flag {
            WString::from("--") + opt_spec.long_flag
        } else {
            WString::from_chars(['-', opt_spec.short_flag])
        };
        opt_spec.vals.push(s);
        return Ok(SUCCESS);
    }

    if let Some(woptarg) = w.woptarg {
        validate_arg(parser, name, opt_spec, is_long_flag, woptarg, streams)?;
    }

    if opt_spec.accumulate_args {
        if let Some(arg) = w.woptarg {
            opt_spec.vals.push(arg.into());
        } else {
            opt_spec.vals.push(WString::new());
        }
    } else {
        // We're depending on `next_opt()` to report that a mandatory value is missing if
        // `opt_spec->arg_type == ArgType::RequiredArgument` and thus return ':' so that we don't
        // take this branch if the mandatory arg is missing.
        opt_spec.vals.clear();
        if let Some(arg) = w.woptarg {
            opt_spec.vals.push(arg.into());
        }
    }

    Ok(SUCCESS)
}

/// An option no specification declares, at the argument before
/// `w.wopt_index`, handled as `opts` says: refused, kept in `$argv` or moved
/// to `$argv_opts`, with the argument it takes as `--unknown-arguments`
/// says. `Ok(true)` where the arguments are at their end.
fn handle_unknown_option<'args>(
    opts: &mut Options<'args>,
    w: &mut WGetopter<'_, 'args, '_>,
    argument: &'args wstr,
    argument_count: usize,
    streams: &mut IoStreams,
) -> Result<bool, ErrorCode> {
    if opts.unknown_handling == UnknownHandling::Error {
        error_format!(Error::UNKNOWN_OPT, argument)
            .cmd(&opts.name)
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }
    // The text after the first '-'.
    let contents = argument.slice_from(1);
    let is_long_flag = contents.starts_with("-");

    if is_long_flag {
        // The option reader reads an unknown long option as a short '-'
        // flag followed by the long flag's name, taken either as the
        // value of '-' or as further short options: undone here.
        let rest = if let Some(value) = w.woptarg {
            assert!(
                w.remaining_text.is_empty(),
                "the option reader gives a value or further options, never both"
            );
            value
        } else {
            w.remaining_text
        };
        // Only the text after '=' is the option's argument.
        w.woptarg = rest.find_char('=').map(|index| &rest[index + 1..]);
        w.remaining_text = L!("");
    }

    // An unknown option is kept, so that one argv serves several argparse
    // calls or its errors are ignored (in completions). The rest of its
    // argument, first, is taken as its value.
    if opts.unknown_arguments() != ArgType::NoArgument && !w.remaining_text.is_empty() {
        assert!(
            w.woptarg.is_none(),
            "the option reader gives a value or further options, never both"
        );
        w.woptarg = Some(w.remaining_text);
        // The reader goes on to the next argument: this group is not its.
        w.remaining_text = L!("");
    }

    // An unknown option that requires an argument and has none yet takes
    // the next.
    let separate_value =
        if opts.unknown_arguments() == ArgType::RequiredArgument && w.woptarg.is_none() {
            if w.wopt_index < w.argv.len() {
                // The reader skips the value.
                w.wopt_index += 1;
                Some(w.argv[w.wopt_index - 1])
            } else {
                // The option is the last argument: it has no argument.
                error_format!(Error::MISSING_OPT_ARG, argument)
                    .cmd(&opts.name)
                    .finish(streams);
                return Err(STATUS_INVALID_ARGS);
            }
        } else {
            None
        };

    // `--<flag>=<value>` of an option that takes no value.
    if opts.unknown_arguments() == ArgType::NoArgument && is_long_flag && contents.contains('=') {
        error_format!(Error::UNEXP_OPT_ARG, argument)
            .cmd(&opts.name)
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }

    if opts.unknown_handling == UnknownHandling::Ignore {
        // Known flags before the unknown one in its group stay in
        // `$argv_opts`, and only the unknown one and its value go to
        // `$argv`.
        let unknown_flag = delete_flag(w, is_long_flag);
        opts.args.push(unknown_flag);
        // A value given as the next argument goes there too.
        if let Some(value) = separate_value {
            opts.args.push(Cow::Borrowed(value));
        }
    } else if let Some(value) = separate_value {
        // `$argv_opts` holds the option and a value given in it.
        w.argv_opts.push(Cow::Borrowed(value));
    }

    // The reader reads further options of this argument.
    if !w.remaining_text.is_empty() {
        w.wopt_index -= 1;
    }

    // The reader is asked for no option past the arguments' end.
    Ok(w.wopt_index == argument_count)
}

fn argparse_parse_flags<'args>(
    parser: &mut Parser,
    opts: &mut Options<'args>,
    argument_count: usize,
    args: &mut [&'args wstr],
    optind: &mut usize,
    streams: &mut IoStreams,
) -> BuiltinResult {
    let mut args_read = Vec::with_capacity(args.len());
    args_read.extend_from_slice(args);

    // "+" means stop at nonopt, "-" means give nonoptions the option character code `1`, and don't
    // reorder.
    let mut short_options = WString::from(if opts.stop_nonopt { L!("+") } else { L!("-") });
    let mut long_options = vec![];
    populate_option_strings(opts, &mut short_options, &mut long_options);

    let mut w = WGetopter::new(&short_options, &long_options, args);
    w.strict_long_opts = opts.strict_long_opts;
    while let Some((opt, long_index)) = w.next_opt_indexed() {
        let is_long_flag = long_index.is_some();
        let argument = args_read[w.wopt_index - 1];
        match opt {
            ':' => {
                builtin_missing_argument(parser, streams, &opts.name, None, argument, false);
                return Err(STATUS_INVALID_ARGS);
            }
            ';' => {
                builtin_unexpected_argument(parser, streams, &opts.name, argument, false);
                return Err(STATUS_INVALID_ARGS);
            }
            '?' => {
                // An unrecognised flag: an implicit integer flag's, or unknown.
                let contents = argument.slice_from(1);
                let implicit = opts.implicit_int_flag;
                if let Some(opt_spec) = opts
                    .specifications
                    .get_mut(&implicit)
                    .filter(|_| fish_wcstol(contents).is_ok())
                {
                    validate_and_store_implicit_int(
                        parser,
                        &opts.name,
                        opt_spec,
                        contents,
                        &mut w,
                        is_long_flag,
                        streams,
                    )?;
                } else if handle_unknown_option(opts, &mut w, argument, argument_count, streams)? {
                    break;
                }
            }
            NON_OPTION_CHAR => {
                // A non-option argument. The `-` that begins the short options
                // stops the reader's reordering, which would put ignored
                // options first: `argparse -i -- -t tango -w` keeps `-t tango
                // -w` in $argv, not `-t -w tango`.
                opts.args.push(Cow::Borrowed(argument));
            }
            // A recognised flag.
            flag => {
                let Some(opt_spec) = opts.specifications.get_mut(&flag) else {
                    unreachable!(
                        "the option reader returns only the flags the specifications declare"
                    )
                };
                handle_flag(parser, &opts.name, opt_spec, is_long_flag, &mut w, streams)?;
            }
        }
    }
    opts.args_opts = w.argv_opts;

    *optind = w.wopt_index;
    Ok(SUCCESS)
}

// This function mimics the `next_opt()` usage found elsewhere in our other builtin commands.
// It's different in that the short and long option structures are constructed dynamically based on
// arguments provided to the `argparse` command.
fn argparse_parse_args<'args>(
    opts: &mut Options<'args>,
    args: &mut [&'args wstr],
    argument_count: usize,
    parser: &mut Parser,
    streams: &mut IoStreams,
) -> BuiltinResult {
    if argument_count <= 1 {
        return Ok(SUCCESS);
    }

    let mut optind = 0usize;
    argparse_parse_flags(parser, opts, argument_count, args, &mut optind, streams)?;

    check_for_mutually_exclusive_flags(opts, streams)?;

    opts.args
        .extend(args[optind..].iter().map(|&s| Cow::Borrowed(s)));

    Ok(SUCCESS)
}

fn check_min_max_args_constraints(opts: &Options, streams: &mut IoStreams) -> BuiltinResult {
    let cmd = &opts.name;

    if opts.args.len() < opts.min_args {
        error_format!(Error::MIN_ARG_COUNT, opts.min_args, opts.args.len())
            .cmd(cmd)
            .finish(streams);
        return Err(STATUS_CMD_ERROR);
    }

    if opts.max_args != usize::MAX && opts.args.len() > opts.max_args {
        error_format!(Error::MAX_ARG_COUNT, opts.max_args, opts.args.len())
            .cmd(cmd)
            .finish(streams);
        return Err(STATUS_CMD_ERROR);
    }

    Ok(SUCCESS)
}

/// Put the result of parsing the supplied args into the caller environment as local vars.
fn set_argparse_result_vars(vars: &EnvStack, local_mode: EnvSetMode, opts: Options) {
    for opt_spec in opts.specifications.values() {
        if opt_spec.num_seen == 0 {
            continue;
        }

        if opt_spec.short_flag_valid {
            let mut var_name = WString::from(VAR_NAME_PREFIX);
            var_name.push(opt_spec.short_flag);
            vars.set(&var_name, local_mode, opt_spec.vals.clone());
        }

        if !opt_spec.long_flag.is_empty() {
            // We do a simple replacement of all non alphanum chars rather than calling
            // escape_string(long_flag, 0, STRING_STYLE_VAR).
            let long_flag = opt_spec
                .long_flag
                .chars()
                .map(|c| if fish_iswalnum(c) { c } else { '_' });
            let var_name_long: WString = VAR_NAME_PREFIX.chars().chain(long_flag).collect();
            vars.set(&var_name_long, local_mode, opt_spec.vals.clone());
        }
    }

    let args = opts.args.into_iter().map(Cow::into_owned).collect();
    vars.set(L!("argv"), local_mode, args);
    let args_opts = opts.args_opts.into_iter().map(Cow::into_owned).collect();
    vars.set(L!("argv_opts"), local_mode, args_opts);
}

/// The `argparse` builtin: the caller's options parsed into its local
/// `_flag_` variables, `$argv` and `$argv_opts`. It is no `getopt`: a
/// builtin sets the caller's variables itself, so nothing is written to be
/// evaluated, and fish's quoting needs no `--unquoted`; long options never
/// begin with one dash, so there is no `--alternative`.
///
/// # Errors
///
/// `STATUS_INVALID_ARGS` for a wrong use of `argparse` itself (said with
/// its stack trace and the hint to its help) or of the options it parses,
/// `STATUS_CMD_ERROR` for a specification it refuses, a count of arguments
/// outside `--min-args` and `--max-args`, or the status a validation script
/// failed with.
///
/// # Panics
///
/// Where the option reader breaks its contract: a flag it returns that no
/// specification declares, or a flag missing from the arguments it records.
pub fn argparse(parser: &mut Parser, streams: &mut IoStreams, args: &mut [&wstr]) -> BuiltinResult {
    let Some(&cmd) = args.first() else {
        return Err(STATUS_INVALID_ARGS);
    };

    let argument_count = args.len();

    let mut opts = Options::new();
    let mut optind = 0usize;
    let retval = parse_cmd_opts(
        &mut opts,
        &mut optind,
        argument_count,
        args,
        cmd,
        parser,
        streams,
    );
    if retval.is_err() {
        // This is an error in argparse usage, so we append the error trailer with a stack trace.
        // The other errors are an error in using *the command* that is using argparse,
        // so our help doesn't apply.
        builtin_print_error_trailer(parser, streams.error, cmd);
        return retval;
    }

    if opts.print_help {
        builtin_print_help(parser, streams, cmd);
        return Ok(SUCCESS);
    }

    parse_exclusive_args(&mut opts, streams)?;

    // wgetopt expects the first argument to be the command, and skips it.
    // if optind was 0 we'd already have returned.
    assert!(
        optind > 0,
        "the option reader skips the command's name, so the index is past it"
    );
    argparse_parse_args(
        &mut opts,
        &mut args[optind - 1..],
        argument_count - optind + 1,
        parser,
        streams,
    )?;

    check_min_max_args_constraints(&opts, streams)?;

    set_argparse_result_vars(
        parser.vars(),
        parser.convert_env_set_mode(ParserEnvSetMode::new(EnvMode::LOCAL)),
        opts,
    );

    Ok(SUCCESS)
}

#[cfg(test)]
mod tests {
    use std::ffi::c_int;
    use std::fmt::Write as _;

    use crate::builtins::shared::tests::{Answer, run, script};

    /// `text` run as a script, with no standard input, after the Shell's
    /// own `_validate_int` (share/functions), the validation an implicit
    /// integer flag runs, is defined.
    fn ran(text: &str) -> Answer {
        let validation = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/share/functions/_validate_int.fish"
        );
        script(&format!("source {validation}\n{text}"), None)
    }

    /// The lines of `text`, each without the white space at its end, but
    /// the variable `input` the script is given.
    fn lines(text: &str) -> Vec<&str> {
        text.lines()
            .map(str::trim_end)
            .filter(|line| !line.starts_with("input "))
            .collect()
    }

    /// The first line of what `answer` said on its standard error.
    fn refusal(answer: &Answer) -> &str {
        answer.error.lines().next().unwrap_or_default()
    }

    /// `argparse` run with `arguments` and the local variables it set
    /// listed by `set -l`, as fish's tests/checks/argparse.fish lists them.
    fn variables(arguments: &str) -> Answer {
        ran(&format!("argparse {arguments}\nset -l"))
    }

    /// `argparse` run with each row's arguments succeeds and lists the
    /// row's variables.
    fn listed_as(table: &[(&str, &[&str])]) {
        for &(arguments, listed) in table {
            let answer = variables(arguments);
            assert_eq!(answer.status, 0, "argparse {arguments}: {}", answer.error);
            assert_eq!(lines(&answer.output), listed, "argparse {arguments}");
        }
    }

    /// Verifies: REQ-SHELL-91. Technique: syntax. Oracle: specification.
    /// `doc_src/cmds/argparse.rst`, "Option Specifications"; each refusal's
    /// message from fish's tests/checks/argparse.fish.
    #[test]
    fn a_malformed_specification_is_refused_with_its_reason() {
        let table: &[(&str, &str)] = &[
            ("h-", "argparse: Invalid option spec 'h-' at char '-'"),
            (
                "/",
                "argparse: Short flag '/' invalid, must be alphanum or '#'",
            ),
            (
                "+help",
                "argparse: Short flag '+' invalid, must be alphanum or '#'",
            ),
            (
                "h/help:",
                "argparse: Invalid option spec 'h/help:' at char ':'",
            ),
            (
                "h-help::",
                "argparse: Invalid option spec 'h-help::' at char ':'",
            ),
            (
                "h-help=x",
                "argparse: Invalid option spec 'h-help=x' at char 'x'",
            ),
            ("h/", "argparse: Invalid option spec 'h/' at char '/'"),
            ("'a=x'", "argparse: Invalid option spec 'a=x' at char 'x'"),
            (
                "''",
                "argparse: An option spec must have at least a short or a long flag",
            ),
            (
                "s/short x/xray s/long -- -s -x --long",
                "argparse: Short flag 's' already defined",
            ),
            (
                "s/short x/xray l/short -- -s -x --long",
                "argparse: Long flag 'short' already defined",
            ),
            (
                "'v#val=' --",
                "argparse: Implicit int short flag 'v' does not allow modifiers like '='",
            ),
            (
                "'#-val=' -- abc -x def",
                "argparse: Implicit int short flag '#' does not allow modifiers like '='",
            ),
            (
                "'#-val' x/xray 'v#val' -- -s -x --long",
                "argparse: Implicit int flag '#' already defined",
            ),
            (
                "'v#val' x/xray '#-val' -- -s -x --long",
                "argparse: Implicit int flag 'v' already defined",
            ),
            (
                "'#val' '#-other' --",
                "argparse: Implicit int flag '\u{e000}' already defined",
            ),
        ];
        for &(arguments, said) in table {
            let answer = ran(&format!("argparse {arguments}"));
            assert_eq!(refusal(&answer), said, "argparse {arguments}");
            assert_eq!(answer.status, 1, "argparse {arguments}");
            assert!(
                answer
                    .error
                    .contains("(Type 'argparse --help' for related documentation)"),
                "a wrong use of argparse itself points to its help"
            );
        }

        let validated_boolean = ran("argparse 'f!echo' hello -- -f\necho $status $_flag_f");
        assert_eq!(
            refusal(&validated_boolean),
            "argparse: Invalid option spec 'f!echo' at char '!'"
        );
        assert_eq!(
            validated_boolean.output, "0 -f\n",
            "the boolean is still declared"
        );
    }

    /// Verifies: REQ-SHELL-91. Technique: boundary. Oracle: specification.
    /// The long-only options a call may declare, each named by a character
    /// of the private use area: 6399 are taken, the 6400th of fish's
    /// tests/checks/argparse.fish is "Too many long-only options".
    #[test]
    fn long_only_options_are_bounded_by_the_private_use_area() {
        let declared = |count: usize| {
            let mut text = String::from("argparse");
            for number in 0..count {
                write!(text, " o{number}").expect("a String takes any text");
            }
            text.push_str(" --");
            ran(&text)
        };
        assert_eq!(declared(6399).status, 0);
        let beyond = declared(6400);
        assert_eq!(beyond.status, 2);
        assert_eq!(refusal(&beyond), "argparse: Too many long-only options");
    }

    /// Verifies: REQ-SHELL-92. Technique: partition. Oracle: specification.
    /// `doc_src/cmds/argparse.rst`, "Example `OPTION_SPECs`", with the
    /// variables fish's tests/checks/argparse.fish lists for each kind.
    #[test]
    fn each_kind_of_option_sets_its_variables_as_its_specification_says() {
        let table: &[(&str, &[&str])] = &[
            ("h/help --", &["argv", "argv_opts"]),
            ("h/help -- help", &["argv help", "argv_opts"]),
            (
                "h/help -- help --help me -h 'a lot more'",
                &[
                    "_flag_h '--help' '-h'",
                    "_flag_help '--help' '-h'",
                    "argv 'help' 'me' 'a lot more'",
                    "argv_opts '--help' '-h'",
                ],
            ),
            (
                "h/help 'a/abc=' 'd/def=?' 'g/ghk=+' -- help --help me --ghk=g1 --abc=ABC --ghk g2 -d -g g3",
                &[
                    "_flag_a ABC",
                    "_flag_abc ABC",
                    "_flag_d",
                    "_flag_def",
                    "_flag_g 'g1' 'g2' 'g3'",
                    "_flag_ghk 'g1' 'g2' 'g3'",
                    "_flag_h --help",
                    "_flag_help --help",
                    "argv 'help' 'me'",
                    "argv_opts '--help' '--ghk=g1' '--abc=ABC' '--ghk' 'g2' '-d' '-g' 'g3'",
                ],
            ),
            (
                "C v -- -C -v arg1 -v arg2",
                &[
                    "_flag_C -C",
                    "_flag_v '-v' '-v'",
                    "argv 'arg1' 'arg2'",
                    "argv_opts '-C' '-v' '-v'",
                ],
            ),
            (
                "'x=' v/verbose -- --verbose arg1 -v -x arg2",
                &[
                    "_flag_v '--verbose' '-v'",
                    "_flag_verbose '--verbose' '-v'",
                    "_flag_x arg2",
                    "argv arg1",
                    "argv_opts '--verbose' '-v' '-x' 'arg2'",
                ],
            ),
            (
                "'o/opt=*' -- -o non-value -oval --opt arg --opt=456",
                &[
                    "_flag_o '' 'val' '' '456'",
                    "_flag_opt '' 'val' '' '456'",
                    "argv 'non-value' 'arg'",
                    "argv_opts '-o' '-oval' '--opt' '--opt=456'",
                ],
            ),
            (
                "installed= foo -- --installed=no --foo",
                &[
                    "_flag_foo --foo",
                    "_flag_installed no",
                    "argv",
                    "argv_opts '--installed=no' '--foo'",
                ],
            ),
            (
                "i-i= /f -- --i=no --f",
                &[
                    "_flag_f --f",
                    "_flag_i no",
                    "argv",
                    "argv_opts '--i=no' '--f'",
                ],
            ),
            (
                "h-help -- --help",
                &["_flag_help --help", "argv", "argv_opts --help"],
            ),
            (
                "'my-flag' -- --my-flag",
                &["_flag_my_flag --my-flag", "argv", "argv_opts --my-flag"],
            ),
        ];
        listed_as(table);
    }

    /// Verifies: REQ-SHELL-92. Technique: partition. Oracle: specification.
    /// `doc_src/cmds/argparse.rst`, "Example `OPTION_SPECs`": an option whose
    /// specification ends in `&` is left out of `argv_opts`, and a `--`
    /// ends the options; the variables of fish's tests/checks/argparse.fish.
    #[test]
    fn deleted_options_and_the_end_of_options_keep_argv_opts_as_specified() {
        let table: &[(&str, &[&str])] = &[
            (
                "'a/long&' -- before -a inbetween --long after",
                &[
                    "_flag_a '-a' '--long'",
                    "_flag_long '-a' '--long'",
                    "argv 'before' 'inbetween' 'after'",
                    "argv_opts",
                ],
            ),
            (
                "'d=?&' a b -- -d -d3 -ad -bd345",
                &[
                    "_flag_a -a",
                    "_flag_b -b",
                    "_flag_d 345",
                    "argv",
                    "argv_opts '-a' '-b'",
                ],
            ),
            (
                "'d&' a b 'v=' -- 0 -adbv124 1 -abdv125 2 -dabv124 3 -vd3",
                &[
                    "_flag_a '-a' '-a' '-a'",
                    "_flag_b '-b' '-b' '-b'",
                    "_flag_d '-d' '-d' '-d'",
                    "_flag_v d3",
                    "argv '0' '1' '2' '3'",
                    "argv_opts '-abv124' '-abv125' '-abv124' '-vd3'",
                ],
            ),
            (
                "'n/name=&' -- -nvalue -n other --name=last --name final",
                &["_flag_n final", "_flag_name final", "argv", "argv_opts"],
            ),
        ];
        listed_as(table);

        let separated = ran(
            "argparse a/alpha -- a --alpha -- b -a\nprintf '%s\\n' $argv\necho\nprintf '%s\\n' $argv_opts",
        );
        assert_eq!(lines(&separated.output), ["a", "b", "-a", "", "--alpha"]);
    }

    /// Verifies: REQ-SHELL-93. Technique: partition. Oracle: specification.
    /// `doc_src/cmds/argparse.rst`, "Integer flag"; the variables of fish's
    /// tests/checks/argparse.fish.
    #[test]
    fn an_implicit_integer_flag_takes_the_last_number_given_as_a_flag() {
        let table: &[(&str, &[&str])] = &[
            (
                "'#-val' -- abc -123 def",
                &["_flag_val 123", "argv 'abc' 'def'", "argv_opts -123"],
            ),
            (
                "v/verbose '#-val' 't/token=' -- -123 a1 --token woohoo --234 -v a2 --verbose",
                &[
                    "_flag_t woohoo",
                    "_flag_token woohoo",
                    "_flag_v '-v' '--verbose'",
                    "_flag_val -234",
                    "_flag_verbose '-v' '--verbose'",
                    "argv 'a1' 'a2'",
                    "argv_opts '-123' '--token' 'woohoo' '--234' '-v' '--verbose'",
                ],
            ),
            (
                "'m#max' -- argle -987 bargle",
                &[
                    "_flag_m 987",
                    "_flag_max 987",
                    "argv 'argle' 'bargle'",
                    "argv_opts -987",
                ],
            ),
            (
                "'m#max' -- argle -987 bargle --max 765",
                &[
                    "_flag_m 765",
                    "_flag_max 765",
                    "argv 'argle' 'bargle'",
                    "argv_opts '-987' '--max' '765'",
                ],
            ),
            (
                "'x#' v/verbose -- -v -v argle -v -x 321 bargle",
                &[
                    "_flag_v '-v' '-v' '-v'",
                    "_flag_verbose '-v' '-v' '-v'",
                    "_flag_x 321",
                    "argv 'argle' 'bargle'",
                    "argv_opts '-v' '-v' '-v' '-x' '321'",
                ],
            ),
            (
                "'#num' installed= -- --installed=5 -5",
                &[
                    "_flag_installed 5",
                    "_flag_num 5",
                    "argv",
                    "argv_opts '--installed=5' '-5'",
                ],
            ),
            (
                "'a/long=+&' '#int&' -- -123 before -a -a inbetween -astuck ater -long=long",
                &[
                    "_flag_a '-a' 'stuck' 'long'",
                    "_flag_int 123",
                    "_flag_long '-a' 'stuck' 'long'",
                    "argv 'before' 'inbetween' 'ater'",
                    "argv_opts",
                ],
            ),
        ];
        listed_as(table);

        let unknown = ran("argparse '#-val' -- abc -x def");
        assert_eq!(refusal(&unknown), "argparse: -x: unknown option");
        assert_eq!(unknown.status, 2);
    }

    /// Verifies: REQ-SHELL-94. Technique: decision-table. Oracle: specification.
    /// `doc_src/cmds/argparse.rst`'s -x/--exclusive; the refusals of fish's
    /// tests/checks/argparse.fish.
    #[test]
    fn mutually_exclusive_options_are_refused_together_and_taken_alone() {
        let table: &[(&str, c_int, &str)] = &[
            (
                "--exclusive=a a/abc b/bcd --",
                1,
                "argparse: exclusive flag string 'a' is not valid",
            ),
            ("--exclusive=a,bcd a/abc b/bcd --", 0, ""),
            ("-x a,bcd a/abc b/bcd -- -a", 0, ""),
            ("-x a,bcd a/abc b/bcd -- --bcd --bcd", 0, ""),
            (
                "-x a,bcd a/abc b/bcd -- --bcd -a",
                2,
                "argparse: a/abc b/bcd: options cannot be used together",
            ),
            ("-x a,b -x abc,c a b abc c -- -a -c", 0, ""),
            (
                "-x a,b -x abc,c a b abc c -- -c --abc",
                2,
                "argparse: abc c/c: options cannot be used together",
            ),
            (
                "-x x,v 'x#' v/verbose -- -v -x 3",
                2,
                "argparse: v/verbose x: options cannot be used together",
            ),
            (
                "-x g,U -x hidden,g g/global U/universal h-hidden -- --hidden --global",
                2,
                "argparse: g/global hidden: options cannot be used together",
            ),
            (
                "--exclusive=a,bcd,e a/abc b/bcd --",
                1,
                "argparse: exclusive flag 'e' is not valid",
            ),
        ];
        for &(arguments, status, said) in table {
            let answer = ran(&format!("argparse {arguments}"));
            assert_eq!(
                answer.status, status,
                "argparse {arguments}: {}",
                answer.error
            );
            assert_eq!(refusal(&answer), said, "argparse {arguments}");
        }
    }

    /// Verifies: REQ-SHELL-95. Technique: boundary. Oracle: specification.
    /// `doc_src/cmds/argparse.rst`'s --min-args and --max-args; the counts
    /// and messages of fish's tests/checks/argparse.fish.
    #[test]
    fn the_count_of_arguments_is_held_between_its_bounds() {
        let table: &[(&str, c_int, &str)] = &[
            (
                "--min-args 1 h/help --",
                1,
                "min-max: expected >= 1 arguments; got 0",
            ),
            (
                "--min-args 1 --",
                1,
                "min-max: expected >= 1 arguments; got 0",
            ),
            ("--min-args 1 --max-args 3 h/help -- arg1", 0, ""),
            ("--min-args 1 --max-args 3 -- arg1", 0, ""),
            ("--min-args 1 --max-args 3 h/help -- arg1 arg2", 0, ""),
            (
                "--min-args 1 --max-args 3 h/help -- --help arg1 arg2 arg3",
                0,
                "",
            ),
            (
                "--min-args 1 --max-args 3 h/help -- arg1 arg2 -h arg3 arg4",
                1,
                "min-max: expected <= 3 arguments; got 4",
            ),
            ("--max-args 1 h/help --", 0, ""),
            ("--max-args 1 h/help -- arg1", 0, ""),
            (
                "--max-args 1 h/help -- arg1 arg2",
                1,
                "min-max: expected <= 1 arguments; got 2",
            ),
            (
                "--max-args 1 -- arg1 arg2",
                1,
                "min-max: expected <= 1 arguments; got 2",
            ),
            (
                "--min-args -1 --",
                2,
                "argparse: Invalid --min-args value '-1'",
            ),
            (
                "--max-args -1 --",
                2,
                "argparse: Invalid --max-args value '-1'",
            ),
            (
                "--min-args many --",
                2,
                "argparse: Invalid --min-args value 'many'",
            ),
        ];
        for &(arguments, status, said) in table {
            let answer = ran(&format!("argparse --name min-max {arguments}"));
            assert_eq!(
                answer.status, status,
                "argparse {arguments}: {}",
                answer.error
            );
            assert_eq!(refusal(&answer), said, "argparse {arguments}");
        }
    }

    /// Verifies: REQ-SHELL-96. Technique: decision-table. Oracle: specification.
    /// `doc_src/cmds/argparse.rst`'s --ignore-unknown, --move-unknown and
    /// --unknown-arguments; each case's variables from fish's
    /// tests/checks/argparse.fish.
    #[test]
    fn unknown_options_are_kept_moved_or_refused_as_asked() {
        let table: &[(&str, &[&str])] = &[
            (
                "-i o -- --long=value --long",
                &["argv '--long=value' '--long'", "argv_opts"],
            ),
            (
                "-i b/break -- '-b kubectl get pods -l name=foo'",
                &[
                    "_flag_b -b",
                    "_flag_break -b",
                    "argv '- kubectl get pods -l name=foo'",
                    "argv_opts -b",
                ],
            ),
            (
                "-u o -- --long=value --long",
                &["argv", "argv_opts '--long=value' '--long'"],
            ),
            (
                "-u b/break -- '-b kubectl get pods -l name=foo'",
                &[
                    "_flag_b -b",
                    "_flag_break -b",
                    "argv",
                    "argv_opts '-b kubectl get pods -l name=foo'",
                ],
            ),
            (
                "-U required f/foo -- --arg val",
                &["argv", "argv_opts '--arg' 'val'"],
            ),
            (
                "-iU required f/foo -- --arg val",
                &["argv '--arg' 'val'", "argv_opts"],
            ),
            (
                "-U required f/foo -- --arg=val",
                &["argv", "argv_opts --arg=val"],
            ),
            ("-U required f/foo -- --arg=", &["argv", "argv_opts --arg="]),
            (
                "-U none -i b= -- -abv=val in --long between -u",
                &[
                    "_flag_b v=val",
                    "argv '-a' 'in' '--long' 'between' '-u'",
                    "argv_opts -bv=val",
                ],
            ),
            (
                "-U none b= -- -abv in --long between -u",
                &[
                    "_flag_b v",
                    "argv 'in' 'between'",
                    "argv_opts '-abv' '--long' '-u'",
                ],
            ),
            (
                "-iU required b= -- -abv -b -b --long -b -u -b",
                &[
                    "_flag_b -b",
                    "argv '-abv' '--long' '-b' '-u' '-b'",
                    "argv_opts '-b' '-b'",
                ],
            ),
            (
                "-uU required b= -- -abv -b -b --long -b -u -b",
                &[
                    "_flag_b -b",
                    "argv",
                    "argv_opts '-abv' '-b' '-b' '--long' '-b' '-u' '-b'",
                ],
            ),
            (
                "--ignore-unknown h i -- -hoa -oia",
                &["_flag_h -h", "argv '-oa' '-oia'", "argv_opts -h"],
            ),
            (
                "--move-unknown --unknown-arguments=optional h i -- -hoa -oia",
                &["_flag_h -h", "argv", "argv_opts '-hoa' '-oia'"],
            ),
            (
                "-i a=+ b=+ -- -a alpha -b bravo -t tango -a aaaa --wurst",
                &[
                    "_flag_a 'alpha' 'aaaa'",
                    "_flag_b bravo",
                    "argv '-t' 'tango' '--wurst'",
                    "argv_opts '-a' 'alpha' '-b' 'bravo' '-a' 'aaaa'",
                ],
            ),
            (
                "-u a=+ b=+ -- -a alpha -b bravo -t tango -a aaaa --wurst",
                &[
                    "_flag_a 'alpha' 'aaaa'",
                    "_flag_b bravo",
                    "argv tango",
                    "argv_opts '-a' 'alpha' '-b' 'bravo' '-t' '-a' 'aaaa' '--wurst'",
                ],
            ),
        ];
        listed_as(table);
    }

    /// Verifies: REQ-SHELL-96. Technique: decision-table. Oracle: specification.
    /// `doc_src/cmds/argparse.rst`'s --unknown-arguments: an unknown option
    /// is refused where its argument breaks the kind asked for, and refused
    /// outright without --ignore-unknown; fish's tests/checks/argparse.fish.
    #[test]
    fn unknown_options_against_their_asked_kind_are_refused() {
        let refused: &[(&str, &str)] = &[
            (
                "-i -U none -- --long=value",
                "argparse: --long=value: option does not take an argument",
            ),
            (
                "-i -U required -- -u",
                "argparse: -u: option requires an argument",
            ),
            (
                "-i -U required -- --long",
                "argparse: --long: option requires an argument",
            ),
            (
                "-U required f/foo -- --arg",
                "argparse: --arg: option requires an argument",
            ),
            (
                "a/alpha -- --banna=value",
                "argparse: --banna=value: unknown option",
            ),
        ];
        for &(arguments, said) in refused {
            let answer = ran(&format!("argparse {arguments}"));
            assert_eq!(answer.status, 2, "argparse {arguments}");
            assert_eq!(refusal(&answer), said, "argparse {arguments}");
        }
    }

    /// Verifies: REQ-SHELL-97. Technique: decision-table. Oracle: specification.
    /// `doc_src/cmds/argparse.rst`'s -S/--strict-longopts and the
    /// abbreviations it forbids; the variables and refusals of fish's
    /// tests/checks/argparse.fish.
    #[test]
    fn long_options_are_abbreviated_unless_strict_and_refused_where_ambiguous() {
        let abbreviated =
            variables("long value=+ -- --lon -long -lon -valu=3 -valu 4 -val=3 -val 4");
        assert_eq!(
            lines(&abbreviated.output),
            [
                "_flag_long '--long' '--long' '--long'",
                "_flag_value '3' '4' '3' '4'",
                "argv",
                "argv_opts '--lon' '-long' '-lon' '-valu=3' '-valu' '4' '-val=3' '-val' '4'",
            ]
        );

        let refused: &[(&str, &str)] = &[
            ("amb ambig -- -am", "argparse: -am: unknown option"),
            ("a ambig -- -ambig", "argparse: -ambig: unknown option"),
            ("long -- -long3", "argparse: -long3: unknown option"),
            ("-S long -- --lon", "argparse: --lon: unknown option"),
            ("-S long -- -long", "argparse: -long: unknown option"),
            (
                "--strict-longopts long -- -lon",
                "argparse: -lon: unknown option",
            ),
            ("-S value=+ -- -valu=3", "argparse: -valu=3: unknown option"),
            (
                "--strict-longopts value=+ -- -valu 4",
                "argparse: -valu: unknown option",
            ),
            (
                "a/alpha -- --alpha=value --banna=value",
                "argparse: --alpha=value: option does not take an argument",
            ),
            (
                "-n foo q r/required= -- foo -qr",
                "foo: -r: option requires an argument",
            ),
            (
                "r/required= -- foo --required",
                "argparse: --required: option requires an argument",
            ),
        ];
        for &(arguments, said) in refused {
            let answer = ran(&format!("argparse {arguments}"));
            assert_eq!(answer.status, 2, "argparse {arguments}");
            assert_eq!(refusal(&answer), said, "argparse {arguments}");
        }
    }

    /// Verifies: REQ-SHELL-98. Technique: partition. Oracle: specification.
    /// `doc_src/cmds/argparse.rst`, "Flag Value Validation": the script sees
    /// `_argparse_cmd`, `_flag_name` and `_flag_value`, what it prints is
    /// said on standard error, and its status refuses the value.
    #[test]
    fn a_validation_script_sees_the_flag_and_refuses_by_its_status() {
        let refused = ran(
            "argparse -n checker 'm/max=!echo $_argparse_cmd $_flag_name $_flag_value; return 57' -- argle --max=83 bargle",
        );
        assert_eq!(refused.status, 57);
        assert_eq!(refusal(&refused), "checker max 83");

        let short = ran("argparse 'm/max=!echo $_flag_name; return 3' -- -m5");
        assert_eq!(short.status, 3);
        assert_eq!(refusal(&short), "m");

        let implicit = ran("argparse 'm#max!echo $_flag_name $_flag_value; return 4' -- -7");
        assert_eq!(implicit.status, 4);
        assert_eq!(refusal(&implicit), "m 7");

        let accepted = variables(
            "'n/num=!test \"$_flag_value\" -lt 10' 'm#max!test \"$_flag_value\" -gt 0' -- --num 5 -8",
        );
        assert_eq!(accepted.status, 0, "{}", accepted.error);
        assert_eq!(
            lines(&accepted.output),
            [
                "_flag_m 8",
                "_flag_max 8",
                "_flag_n 5",
                "_flag_num 5",
                "argv",
                "argv_opts '--num' '5' '-8'",
            ]
        );

        // `_validate_int` says why on its standard error, which a
        // validation script's caller does not take: `check` passes it to its
        // output, which argparse says.
        let check = "function check --no-scope-shadowing\n_validate_int $argv 2>&1\nend\n";
        let checked: &[(&str, &str)] = &[
            (
                "'x#!check --min 500' v/verbose -- -v -v -x 499 -v",
                "argparse: Value '499' for flag 'x' less than min allowed of '500'",
            ),
            (
                "'m#max!check --min 1 --max 1' -- argle -m2 bargle",
                "argparse: Value '2' for flag 'm' greater than max allowed of '1'",
            ),
            (
                "'m#max!check --min 0 --max 1' -- argle --max=-1 bargle",
                "argparse: Value '-1' for flag 'max' less than min allowed of '0'",
            ),
            (
                "'i=!check' 'o=!check' -- -i 2 -o banana",
                "argparse: Value 'banana' for flag 'o' is not an integer",
            ),
            (
                "'i=!check' 'o=!check' -- -i -o banana",
                "argparse: Value '-o' for flag 'i' is not an integer",
            ),
            (
                "installed='!check --max 12' foo -- --foo --installed=error --foo",
                "argparse: Value 'error' for flag 'installed' is not an integer",
            ),
        ];
        for &(arguments, said) in checked {
            let answer = ran(&format!("{check}argparse {arguments}"));
            assert_eq!(answer.status, 1, "argparse {arguments}");
            assert_eq!(refusal(&answer), said, "argparse {arguments}");
        }
        assert_eq!(ran("functions -e check").status, 0);
        // An implicit integer flag without a script of its own is checked
        // by `_validate_int`.
        for arguments in [
            "'m#max' -- argle --max 765x bargle",
            "'m#max' -- argle -ma1 bargle",
        ] {
            let answer = ran(&format!("argparse {arguments}\nor echo refused $status"));
            assert_eq!(lines(&answer.output), ["refused 1"], "argparse {arguments}");
        }

        let in_range = variables("'x#!_validate_int --max 500' v/verbose -- -v -v -x 499 -v");
        assert_eq!(
            lines(&in_range.output),
            [
                "_flag_v '-v' '-v' '-v'",
                "_flag_verbose '-v' '-v' '-v'",
                "_flag_x 499",
                "argv",
                "argv_opts '-v' '-v' '-x' '499' '-v'",
            ]
        );
        for arguments in [
            "'m/max=!_validate_int --min 0 --max 1' -- argle --max=0 bargle",
            "'m/max=!_validate_int --min 0 --max 1' -- argle --max=1 bargle",
            "'i=!_validate_int' 'o=!_validate_int' -- -i 2 -o 3",
        ] {
            assert_eq!(variables(arguments).status, 0, "argparse {arguments}");
        }

        let optional = variables("'o/opt=?!test -n \"$_flag_value\"' -- -o --opt=x");
        assert_eq!(optional.status, 0, "{}", optional.error);
        assert_eq!(
            lines(&optional.output),
            [
                "_flag_o x",
                "_flag_opt x",
                "argv",
                "argv_opts '-o' '--opt=x'"
            ]
        );
    }

    /// Verifies: REQ-SHELL-99, REQ-SHELL-476. Technique: partition. Oracle: specification.
    /// `doc_src/cmds/argparse.rst`, "Options" and "Usage": the required --,
    /// --name and its default, the function's name, and --help, which
    /// prints the builtin's page, compiled in from `doc_src`; the messages of
    /// fish's tests/checks/argparse.fish.
    #[test]
    fn argparse_s_own_options_and_separator_are_read_before_the_specifications() {
        let refused: &[(&str, &str)] = &[
            ("", "argparse: Missing -- separator"),
            ("h/help", "argparse: Missing -- separator"),
            ("-U", "argparse: -U: option requires an argument"),
            (
                "--unknown-arguments what --",
                "argparse: Invalid --unknown-arguments value 'what'",
            ),
            (
                "-i --move-unknown --",
                "argparse: --ignore-unknown --move-unknown: options cannot be used together",
            ),
            ("--bogus --", "argparse: --bogus: unknown option"),
            (
                "--stop-nonopt=yes --",
                "argparse: --stop-nonopt=yes: option does not take an argument",
            ),
        ];
        for &(arguments, said) in refused {
            let answer = ran(&format!("argparse {arguments}"));
            assert_eq!(answer.status, 2, "argparse {arguments}");
            assert_eq!(refusal(&answer), said, "argparse {arguments}");
            assert!(
                answer
                    .error
                    .contains("(Type 'argparse --help' for related documentation)")
            );
        }

        let in_function =
            ran("function notargparse\nargparse a/alpha -- --banana\nend\nnotargparse");
        assert_eq!(
            refusal(&in_function),
            "notargparse: --banana: unknown option"
        );
        assert_eq!(ran("functions -e notargparse").status, 0);
        let named = ran("argparse --name=mine a/alpha -- --banana");
        assert_eq!(refusal(&named), "mine: --banana: unknown option");

        let nameless = run(super::argparse, &[]);
        assert_eq!(
            (nameless.status, nameless.error.as_str()),
            (2, ""),
            "a call without even its own name is refused silently"
        );

        let help = ran("argparse --help\necho $status");
        assert_eq!(help.status, 0);
        assert_eq!(
            help.output,
            format!("{}0\n", crate::builtins::page("argparse").text)
        );
    }

    /// Verifies: REQ-SHELL-100. Technique: partition. Oracle: specification.
    /// `doc_src/cmds/argparse.rst`'s -s/--stop-nonopt: the scan stops at the
    /// first argument that is no option; fish's tests/checks/argparse.fish.
    #[test]
    fn stop_nonopt_leaves_everything_after_the_first_non_option() {
        let stopped = variables(
            "--stop-nonopt h/help 'a/abc=' -- -a A1 -h --abc A2 non-opt 'second non-opt' --help",
        );
        assert_eq!(
            lines(&stopped.output),
            [
                "_flag_a A2",
                "_flag_abc A2",
                "_flag_h -h",
                "_flag_help -h",
                "argv 'non-opt' 'second non-opt' '--help'",
                "argv_opts '-a' 'A1' '-h' '--abc' 'A2'",
            ]
        );
        let bare = variables("-s -- hello");
        assert_eq!(bare.status, 0);
        assert_eq!(lines(&bare.output), ["argv hello", "argv_opts"]);
    }
}
