// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/set.rs`; its panics cut, the message
//! catalogue's look-up cut, its names by atomos's rules, its items documented
//! and tests added.
//!
//! The `set` builtin: it sets, appends to, erases, queries, lists and shows
//! the shell's variables, whole or at the indexes an argument names. A
//! module of its own, as every builtin is: the builtins' table names its
//! entry, [`set`], and `read` shares its check of the export switches,
//! `set_export_mode`.

use atomos_aosh_common::{EscapeFlags, EscapeStringStyle, escape, escape_string};
use atomos_aosh_widestring::ELLIPSIS_CHAR;

use super::prelude::*;
use crate::builtins::Error;
use crate::common::valid_var_name;
use crate::env::{
    EnvMode, EnvStackSetResult, EnvVar, Environment, INHERITED_VARS, handle_env_return,
};
use crate::event::{self, Event};
use crate::expand::{expand_escape_string, expand_escape_variable};
use crate::history::{History, history_id};
use crate::parse_execution::varname_error;
use crate::parser::ParserEnvSetMode;
use crate::wutil::wcstoi::{self, wcstoi_partial};
use crate::{error_format, error_text};

/// What the options of one `set` asked.
#[derive(Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each switch of the command line is given or not on its own; which mode they make \
              together is decided once, in `set`, after they are checked against each other"
)]
struct Options {
    /// `-h`: the help, and nothing else.
    print_help: bool,
    /// `-S`: the variables described.
    show: bool,
    /// The scope and the export and path switches asked.
    set_mode: ParserEnvSetMode,
    /// `-e`: the variables erased.
    erase: bool,
    /// `-n`: the names listed.
    list: bool,
    /// `-q`: the variables queried.
    query: bool,
    /// Whether long values are shortened when listed (`-L` clears it).
    shorten_ok: bool,
    /// `-a`: the values appended.
    append: bool,
    /// `-p`: the values prepended.
    prepend: bool,
    /// Whether a success keeps the status before it (an assignment's).
    preserve_failure_exit_status: bool,
    /// `--no-event`: no variable event fired.
    no_event: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            print_help: false,
            show: false,
            set_mode: ParserEnvSetMode::user(EnvMode::default()),
            erase: false,
            list: false,
            query: false,
            shorten_ok: true,
            append: false,
            prepend: false,
            preserve_failure_exit_status: true,
            no_event: false,
        }
    }
}

/// Records in `export` whether a variable is exported (`value`), refusing
/// with `cmd`'s message where the other answer was given already: `set`'s
/// and `read`'s `-x` and `-u`.
pub(crate) fn set_export_mode(
    parser: &Parser,
    streams: &mut IoStreams,
    cmd: &wstr,
    export: &mut Option<bool>,
    value: bool,
) -> Result<(), ErrorCode> {
    // Variables can only have one export status.
    if *export == Some(!value) {
        error_text!(Error::EXPORT_UNEXPORT)
            .cmd(cmd)
            .full_trailer(parser)
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }
    *export = Some(value);
    Ok(())
}

/// Records in `pathvar` whether a variable is a path variable (`value`),
/// refusing where the other answer was given already: `--path` and
/// `--unpath`.
fn set_pathvar_mode(
    parser: &Parser,
    streams: &mut IoStreams,
    cmd: &wstr,
    pathvar: &mut Option<bool>,
    value: bool,
) -> Result<(), ErrorCode> {
    // Variables can only have one path status.
    if *pathvar == Some(!value) {
        error_text!(Error::PATH_UNPATH)
            .cmd(cmd)
            .full_trailer(parser)
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }
    *pathvar = Some(value);
    Ok(())
}

/// The character `--path` is read as.
const PATH_ARG: char = 1 as char;
/// The character `--unpath` is read as.
const UNPATH_ARG: char = 2 as char;
/// The character `--no-event` is read as.
const NO_EVENT_ARG: char = 3 as char;

/// Says that `args[optind - 1]` is no option of `set`; where it is a
/// shell's `-o`, says first that the Shell has no shell options, and how
/// to get what `vi` and `ed` asked.
fn refuse_unknown_option(
    parser: &Parser,
    streams: &mut IoStreams,
    cmd: &wstr,
    args: &[&wstr],
    optind: usize,
) {
    // Specifically detect `set -o` because people might be bringing over bashisms.
    if args[optind - 1].starts_with("-o") {
        let mut error = error_text!("aosh does not have shell options.");

        if let Some(&asked) = args.get(optind) {
            error.append_assign_to_message('\n');
            if asked == "vi" {
                // Tell the vi users how to get what they need.
                error
                    .append_assign_to_message(L!("To enable vi-mode, run `fish_vi_key_bindings`."));
            } else if asked == "ed" {
                // This should be enough for make ed users feel at home
                error.append_assign_to_message(L!("?\n?\n?\n"));
            }
        }
        error.finish(streams);
    }

    builtin_unknown_option(parser, streams, cmd, args[optind - 1], false);
}

impl Options {
    /// Takes the option `option` into the options: false where it is
    /// none of `set`'s (`?`, an option the reading did not know).
    fn take(
        &mut self,
        option: char,
        cmd: &wstr,
        parser: &Parser,
        streams: &mut IoStreams,
    ) -> Result<bool, ErrorCode> {
        let mode = &mut self.set_mode.mode;
        match option {
            'a' => self.append = true,
            'e' => {
                self.erase = true;
                self.preserve_failure_exit_status = false;
            }
            'f' => mode.function = true,
            'g' => mode.global = true,
            'h' => self.print_help = true,
            'l' => mode.local = true,
            'n' => {
                self.list = true;
                self.preserve_failure_exit_status = false;
            }
            'p' => self.prepend = true,
            'q' => {
                self.query = true;
                self.preserve_failure_exit_status = false;
            }
            'x' => set_export_mode(parser, streams, cmd, &mut mode.export, true)?,
            'u' => set_export_mode(parser, streams, cmd, &mut mode.export, false)?,
            PATH_ARG => set_pathvar_mode(parser, streams, cmd, &mut mode.pathvar, true)?,
            UNPATH_ARG => set_pathvar_mode(parser, streams, cmd, &mut mode.pathvar, false)?,
            NO_EVENT_ARG => self.no_event = true,
            'U' => mode.universal = true,
            'L' => self.shorten_ok = false,
            'S' => {
                self.show = true;
                self.preserve_failure_exit_status = false;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// Reads `set`'s options from `args`: the options and the index of the
    /// first argument after them, or none where the help was asked and
    /// written. A refusal is said on standard error and answered with its
    /// status.
    fn parse(
        cmd: &wstr,
        args: &mut [&wstr],
        parser: &mut Parser,
        streams: &mut IoStreams,
    ) -> Result<Option<(Options, usize)>, ErrorCode> {
        // Variables used for parsing the argument list. This command is atypical in using the "+"
        // (REQUIRE_ORDER) option for flag parsing. This is not typical of most fish commands. It means
        // we stop scanning for flags when the first non-flag argument is seen.
        const SHORT_OPTS: &wstr = L!("+LSUaefghlnpqux");
        const LONG_OPTS: &[WOption] = &[
            wopt(L!("export"), NoArgument, 'x'),
            wopt(L!("global"), NoArgument, 'g'),
            wopt(L!("function"), NoArgument, 'f'),
            wopt(L!("local"), NoArgument, 'l'),
            wopt(L!("erase"), NoArgument, 'e'),
            wopt(L!("names"), NoArgument, 'n'),
            wopt(L!("unexport"), NoArgument, 'u'),
            wopt(L!("universal"), NoArgument, 'U'),
            wopt(L!("long"), NoArgument, 'L'),
            wopt(L!("query"), NoArgument, 'q'),
            wopt(L!("show"), NoArgument, 'S'),
            wopt(L!("append"), NoArgument, 'a'),
            wopt(L!("prepend"), NoArgument, 'p'),
            wopt(L!("path"), NoArgument, PATH_ARG),
            wopt(L!("unpath"), NoArgument, UNPATH_ARG),
            wopt(L!("no-event"), NoArgument, NO_EVENT_ARG),
            wopt(L!("help"), NoArgument, 'h'),
        ];

        let mut opts = Self::default();

        let mut w = WGetopter::new(SHORT_OPTS, LONG_OPTS, args);
        while let Some(c) = w.next_opt() {
            match c {
                ';' => {
                    builtin_unexpected_argument(
                        parser,
                        streams,
                        cmd,
                        args[w.wopt_index - 1],
                        false,
                    );
                    return Err(STATUS_INVALID_ARGS);
                }
                c => {
                    if !opts.take(c, cmd, parser, streams)? {
                        let optind = w.wopt_index;
                        refuse_unknown_option(parser, streams, cmd, args, optind);
                        return Err(STATUS_INVALID_ARGS);
                    }
                }
            }
        }

        let optind = w.wopt_index;

        if opts.print_help {
            builtin_print_help(parser, streams, cmd);
            return Ok(None);
        }

        Self::validate(&opts, cmd, args, optind, parser, streams)?;

        Ok(Some((opts, optind)))
    }

    /// Refuses the options that contradict each other, and `-e` without a
    /// name.
    fn validate(
        opts: &Self,
        cmd: &wstr,
        args: &[&wstr],
        optind: usize,
        parser: &Parser,
        streams: &mut IoStreams,
    ) -> Result<(), ErrorCode> {
        let mode = &opts.set_mode.mode;
        let scopes = [mode.local, mode.function, mode.global, mode.universal]
            .into_iter()
            .filter(|scope| *scope)
            .count();
        let refusal = if opts.query && (opts.erase || opts.list) {
            // Can't query and erase or list.
            Error::INVALID_OPT_COMBO
        } else if opts.erase && opts.list {
            // We can't both list and erase variables.
            Error::INVALID_OPT_COMBO
        } else if scopes > 1 && !opts.erase {
            // Variables can only have one scope, unless we are erasing a variable, in which
            // case we can erase from several in one go.
            Error::MULTIPLE_SCOPES
        } else if opts.erase && mode.export.is_some() {
            // Trying to erase and (un)export at the same time doesn't make sense.
            Error::INVALID_OPT_COMBO
        } else if opts.show && (scopes > 0 || opts.erase || opts.list || mode.export.is_some()) {
            // The --show flag cannot be combined with any other flag.
            Error::INVALID_OPT_COMBO
        } else if args.len() == optind && opts.erase {
            error_format!(Error::MISSING_OPT_ARG, L!("--erase"))
                .cmd(cmd)
                .full_trailer(parser)
                .finish(streams);
            return Err(STATUS_INVALID_ARGS);
        } else {
            return Ok(());
        };
        error_text!(refusal)
            .cmd(cmd)
            .full_trailer(parser)
            .finish(streams);
        Err(STATUS_INVALID_ARGS)
    }
}

// Check if we are setting a uvar and a global of the same name exists. See
// fish-shell issue 806
fn warn_if_uvar_shadows_global(
    cmd: &wstr,
    opts: &Options,
    dest: &wstr,
    streams: &mut IoStreams,
    parser: &Parser,
) {
    if opts.set_mode.mode.universal
        && parser.is_interactive()
        && parser.vars().getf(dest, EnvMode::GLOBAL).is_some()
    {
        error_format!(
            "successfully set universal '%s'; but a global by that name shadows it",
            dest
        )
        .cmd(cmd)
        .finish(streams);
    }
}

/// Call vars.set. If this is a path variable, e.g. PATH, validate the elements. On error, print a
/// description of the problem to stderr.
fn env_set_reporting_errors(
    cmd: &wstr,
    opts: &Options,
    key: &wstr,
    mode: ParserEnvSetMode,
    list: Vec<WString>,
    streams: &mut IoStreams,
    parser: &mut Parser,
) -> EnvStackSetResult {
    let retval = if opts.no_event {
        parser.set_var(key, mode, list)
    } else {
        parser.set_var_and_fire(key, mode, list)
    };
    // If this returned OK, the parser already fired the event.
    handle_env_return(retval, cmd, key, streams);
    retval
}

/// An index expression `set` cannot read: what follows where it stopped.
struct MalformedIndex {
    /// The expression from the place it could not be read on.
    rest: WString,
}

impl MalformedIndex {
    /// What `set` says of it on standard error.
    fn said(&self) -> WString {
        let mut said = error_format!("Invalid index starting at '%s'", self.rest)
            .cmd(L!("set"))
            .said();
        said.push_str("\n\n");
        said
    }
}

/// A variable's name, the variable where it is set, and the indexes an
/// argument names of it, made positive and ranges expanded.
#[derive(Debug, Default)]
struct SplitVar<'a> {
    /// The variable's name.
    varname: &'a wstr,
    /// The variable, where it is set in the scope asked.
    var: Option<EnvVar>,
    /// The indexes named, one-based; a negative one counted from the end.
    indexes: Vec<isize>,
}

impl SplitVar<'_> {
    /// Return the number of elements in our variable, or 0 if missing.
    fn varsize(&self) -> usize {
        self.var.as_ref().map_or(0, |var| var.as_list().len())
    }
}

/// Extract indexes from an argument of the form `var_name[index1 index2...]`.
/// The argument `arg` is split into a variable name and list of indexes, which is returned by
/// reference. Indexes are "expanded" in the sense that range expressions .. and negative values are
/// handled.
///
/// Returns:
///   a split var on success, `None` on error, in which case an error will have been printed.
///   If no index is found, this leaves indexes empty.
fn split_var_and_indexes<'a>(
    arg: &'a wstr,
    mode: EnvMode,
    vars: &dyn Environment,
    streams: &mut IoStreams,
) -> Option<SplitVar<'a>> {
    match split_var_and_indexes_internal(arg, mode, vars) {
        Ok(split) => Some(split),
        Err(malformed) => {
            streams.error.append(&malformed.said());
            None
        }
    }
}

/// `c` with the white space at its start skipped.
fn skip_white_space(mut c: &wstr) -> &wstr {
    while !c.is_empty() && c.char_at(0).is_whitespace() {
        c = c.slice_from(1);
    }
    c
}

/// [`split_var_and_indexes`]'s reading, the expression it could not read
/// returned.
fn split_var_and_indexes_internal<'a>(
    arg: &'a wstr,
    mode: EnvMode,
    vars: &dyn Environment,
) -> Result<SplitVar<'a>, MalformedIndex> {
    let mut res = SplitVar::default();
    let open_bracket = arg.find_char('[');
    res.varname = open_bracket.map_or(arg, |b| &arg[..b]);
    res.var = vars.getf(res.varname, mode);
    let Some(open_bracket) = open_bracket else {
        // Common case of no bracket
        return Ok(res);
    };

    // We need the length of the array to validate the indexes.
    let len = isize::try_from(res.varsize()).unwrap_or(isize::MAX);
    // Convert negative index to a positive index.
    let convert_negative_index = |i: isize| -> isize { if i >= 0 { i } else { len + i + 1 } };
    let mut c = arg.slice_from(open_bracket + 1);

    while c.char_at(0) != ']' {
        let mut consumed = 0;
        let l_ind: isize;
        if res.indexes.is_empty() && c.char_at(0) == '.' && c.char_at(1) == '.' {
            // If we are at the first index expression, a missing start-index means the range starts
            // at the first item.
            l_ind = 1; // first index
        } else {
            l_ind = wcstoi_partial(c, wcstoi::Options::default(), &mut consumed).map_err(|_| {
                MalformedIndex {
                    rest: c.slice_from(consumed).to_owned(),
                }
            })?;
            c = skip_white_space(c.slice_from(consumed));
        }

        let l_ind = convert_negative_index(l_ind);

        if c.char_at(0) == '.' && c.char_at(1) == '.' {
            // If we are at the last index range expression, a missing end-index means the range
            // spans until the last item.
            c = c.slice_from(2);
            let l_ind2: isize;
            let consumed_before = consumed;
            if res.indexes.is_empty() && c.char_at(0) == ']' {
                l_ind2 = -1;
            } else {
                l_ind2 =
                    wcstoi_partial(c, wcstoi::Options::default(), &mut consumed).map_err(|_| {
                        MalformedIndex {
                            rest: c.slice_from(consumed - consumed_before).to_owned(),
                        }
                    })?;
                c = skip_white_space(c.slice_from(consumed));
            }

            let l_ind2 = convert_negative_index(l_ind2);
            if l_ind < l_ind2 {
                res.indexes.extend(l_ind..=l_ind2);
            } else {
                res.indexes.extend((l_ind2..=l_ind).rev());
            }
        } else {
            res.indexes.push(l_ind);
        }
    }

    Ok(res)
}

/// Given a list of values and 1-based indexes, return a new list with those elements removed.
/// Note this deliberately accepts both args by value, as it modifies them both.
fn erased_at_indexes(mut input: Vec<WString>, mut indexes: Vec<isize>) -> Vec<WString> {
    // Sort our indexes into *descending* order.
    indexes.sort_by_key(|&index| std::cmp::Reverse(index));

    // Remove duplicates.
    indexes.dedup();

    // Now when we walk indexes, we encounter larger indexes first.
    for index in indexes {
        let Ok(index) = usize::try_from(index) else {
            continue;
        };
        if index > 0 && index <= input.len() {
            // One-based indexing!
            input.remove(index - 1);
        }
    }
    input
}

/// The longest value listed whole; a longer one is cut to
/// [`SHORTENED_LENGTH`] characters and an ellipsis.
const LONGEST_LISTED: usize = 64;

/// The characters a shortened value keeps.
const SHORTENED_LENGTH: usize = 60;

/// The history's items as `set` lists `$history`: escaped, separated by
/// spaces, from the newest on, until the text is [`LONGEST_LISTED`]
/// characters long.
fn listed_history(parser: &Parser) -> WString {
    let history = History::new(history_id(parser.vars()));
    let mut listed = WString::new();
    for item in (1..history.size()).map_while(|index| history.item_at_index(index)) {
        if listed.len() >= LONGEST_LISTED {
            break;
        }
        if !listed.is_empty() {
            listed.push(' ');
        }
        listed += &expand_escape_string(item.str())[..];
    }
    listed
}

/// Print the names of all environment variables in the scope. It will include the values unless the
/// `set --names` flag was used.
fn list(opts: &Options, parser: &Parser, streams: &mut IoStreams) {
    let names_only = opts.list;
    let mut names = parser.vars().get_names(opts.set_mode.mode);
    names.sort();

    for key in names {
        let mut out = key.clone();

        if !names_only {
            let mut val = WString::new();
            if opts.shorten_ok && key == "history" {
                val = listed_history(parser);
            } else if let Some(var) = parser.vars().getf_unless_empty(&key, opts.set_mode.mode) {
                val = expand_escape_variable(&var);
            }
            if !val.is_empty() {
                let shorten = opts.shorten_ok && val.len() > LONGEST_LISTED;
                if shorten {
                    val.truncate(SHORTENED_LENGTH);
                }
                out.push(' ');
                out.push_utfstr(&val);

                if shorten {
                    out.push(ELLIPSIS_CHAR);
                }
            }
        }

        out.push('\n');
        streams.out.append(&out);
    }
}

/// `set -q`: the status is the number of the names, and of the indexes
/// named, that are not set, 255 where no name is given.
fn query(
    cmd: &wstr,
    opts: &Options,
    parser: &Parser,
    streams: &mut IoStreams,
    args: &[&wstr],
) -> BuiltinResult {
    let mut retval = 0;
    let mode = opts.set_mode.mode;

    // No variables given, this is an error.
    // 255 is the maximum return code we allow.
    if args.is_empty() {
        return Err(STATUS_NO_VARIABLES_GIVEN);
    }

    for arg in args {
        let Some(split) = split_var_and_indexes(arg, mode, parser.vars(), streams) else {
            builtin_print_error_trailer(parser, streams.error, cmd);
            return Err(STATUS_CMD_ERROR);
        };

        if split.indexes.is_empty() {
            // No indexes, just increment if our variable is missing.
            if split.var.is_none() {
                retval += 1;
            }
        } else {
            // Increment for every index out of range.
            let varsize = split.varsize();
            for index in split.indexes {
                if !usize::try_from(index).is_ok_and(|index| (1..=varsize).contains(&index)) {
                    retval += 1;
                }
            }
        }
    }

    BuiltinResult::from_dynamic(retval)
}

/// One scope `set -S` describes a variable in.
#[derive(Debug, Clone, Copy)]
enum Scope {
    /// The innermost block's.
    Local,
    /// The shell's.
    Global,
    /// Every shell's of the user, kept on disk.
    Universal,
}

impl Scope {
    /// The scopes, in the order `set -S` describes them.
    const ALL: [Scope; 3] = [Scope::Local, Scope::Global, Scope::Universal];

    /// The scope's name, as `set -S` says it.
    fn name(self) -> &'static wstr {
        match self {
            Scope::Local => L!("local"),
            Scope::Global => L!("global"),
            Scope::Universal => L!("universal"),
        }
    }

    /// The mode a variable is looked up by in this scope alone.
    fn mode(self) -> EnvMode {
        match self {
            Scope::Local => EnvMode::LOCAL,
            Scope::Global => EnvMode::GLOBAL,
            Scope::Universal => EnvMode::UNIVERSAL,
        }
    }
}

/// The elements `set -S` writes of a list longer than this: the first and
/// the last half of it, an ellipsis between.
const LONGEST_SHOWN: usize = 100;

/// Writes how `var_name` is set in `scope`, and its elements; nothing where
/// it is not set there.
fn show_scope(var_name: &wstr, scope: Scope, streams: &mut IoStreams, vars: &dyn Environment) {
    let Some(var) = vars.getf(var_name, scope.mode()) else {
        return;
    };

    let exportv = if var.exports() {
        L!("exported")
    } else {
        L!("unexported")
    };
    let pathvarv = if var.is_pathvar() {
        L!(" a path variable")
    } else {
        L!("")
    };
    let values = var.as_list();
    streams.out.append(&sprintf!(
        "$%s: set in %s scope, %s,%s with %d elements",
        var_name,
        scope.name(),
        exportv,
        pathvarv,
        values.len()
    ));
    // Read-only as `set` sees it: PWD, which the Shell itself sets on
    // `cd`, is shown so, as every variable `set` refuses to change.
    if EnvVar::flags_for(var_name).read_only {
        streams.out.appendln(L!(" (read-only)"));
    } else {
        streams.out.append('\n');
    }

    let half = LONGEST_SHOWN / 2;
    let elided = values.len() > LONGEST_SHOWN;
    for (i, value) in values.iter().enumerate() {
        if elided && i == half {
            // print a mid-line ellipsis because we are eliding lines not words
            streams.out.appendln(L!("\u{22EF}"));
        }
        if elided && i >= half && i < values.len() - half {
            continue;
        }
        let escaped_val = escape_string(
            value,
            EscapeStringStyle::Script(EscapeFlags {
                no_printables: true,
                no_quoted: true,
                ..Default::default()
            }),
        );
        streams
            .out
            .append(&sprintf!("$%s[%d]: |%s|\n", var_name, i + 1, &escaped_val));
    }
}

/// Writes how `name` is set in each scope, and the value it was inherited
/// with from the environment, where it was.
fn show_variable(name: &wstr, streams: &mut IoStreams, vars: &dyn Environment) {
    for scope in Scope::ALL {
        show_scope(name, scope, streams, vars);
    }

    // Show the originally imported value as a debugging aid.
    if let Some(inherited) = INHERITED_VARS
        .get()
        .and_then(|inherited| inherited.get(name))
    {
        let escaped_val = escape_string(
            inherited,
            EscapeStringStyle::Script(EscapeFlags {
                no_printables: true,
                no_quoted: true,
                ..Default::default()
            }),
        );
        streams.out.appendln(&sprintf!(
            "$%s: originally inherited as |%s|",
            name,
            escaped_val
        ));
    }
}

/// Show mode. Show information about the named variable(s).
fn show(cmd: &wstr, parser: &Parser, streams: &mut IoStreams, args: &[&wstr]) -> BuiltinResult {
    let vars = parser.vars();
    if args.is_empty() {
        // show all vars
        let mut names = vars.get_names(EnvMode::default());
        names.sort();
        for name in names.iter().filter(|name| *name != "history") {
            show_variable(name, streams, vars);
        }
        return Ok(SUCCESS);
    }
    for arg in args.iter().copied() {
        let bracket = arg.find(L!("["));
        let arg = bracket.map_or(arg, |position| &arg[..position]);

        if !valid_var_name(arg) {
            varname_error(cmd, arg).full_trailer(parser).finish(streams);
            return Err(STATUS_INVALID_ARGS);
        }

        if bracket.is_some() {
            error_text!("`set --show` does not allow slices with the var names")
                .cmd(cmd)
                .full_trailer(parser)
                .finish(streams);
            return Err(STATUS_CMD_ERROR);
        }

        show_variable(arg, streams, vars);
    }

    Ok(SUCCESS)
}

/// `set -e` in the one scope of `set_mode`: each argument's variable, or
/// its elements at the indexes it names, erased, `ret` the status of the
/// last that failed. An argument that names no variable, or indexes of
/// one that is not set, ends it with its refusal.
fn erase_in_scope(
    cmd: &wstr,
    opts: &Options,
    parser: &mut Parser,
    streams: &mut IoStreams,
    args: &[&wstr],
    set_mode: ParserEnvSetMode,
    ret: &mut BuiltinResult,
) -> Result<(), ErrorCode> {
    for arg in args {
        let Some(split) = split_var_and_indexes(arg, set_mode.mode, parser.vars(), streams) else {
            builtin_print_error_trailer(parser, streams.error, cmd);
            return Err(STATUS_CMD_ERROR);
        };

        if !valid_var_name(split.varname) {
            varname_error(cmd, split.varname)
                .full_trailer(parser)
                .finish(streams);
            return Err(STATUS_INVALID_ARGS);
        }
        let retval;
        if split.indexes.is_empty() {
            // unset the var
            retval = parser.remove_var(split.varname, set_mode);
            // When a non-existent-variable is unset, return NotFound as $status
            // but do not emit any errors at the console as a compromise between user
            // friendliness and correctness.
            if retval != EnvStackSetResult::NotFound {
                handle_env_return(retval, cmd, split.varname, streams);
            }
            if retval == EnvStackSetResult::Ok && !opts.no_event {
                event::fire(parser, Event::variable_erase(split.varname.to_owned()));
            }
        } else {
            // remove just the specified indexes of the var
            let Some(var) = split.var else {
                return Err(STATUS_CMD_ERROR);
            };
            let result = erased_at_indexes(var.as_list().to_owned(), split.indexes);
            retval = env_set_reporting_errors(
                cmd,
                opts,
                split.varname,
                set_mode,
                result,
                streams,
                parser,
            );
        }

        // Set $status to the last error value.
        // This is cheesy, but I don't expect this to be checked often.
        if retval != EnvStackSetResult::Ok {
            *ret = retval.into();
        }
    }
    Ok(())
}

/// `set -e`: in each scope given, from the innermost out, or in the
/// narrowest the variable is set in where none is given.
fn erase(
    cmd: &wstr,
    opts: &Options,
    parser: &mut Parser,
    streams: &mut IoStreams,
    args: &[&wstr],
) -> BuiltinResult {
    // `set -e` is allowed to be called with multiple scopes.
    let scopes: [for<'a> fn(&'a mut EnvMode) -> &'a mut bool; 4] = [
        |mode| &mut mode.local,
        |mode| &mut mode.function,
        |mode| &mut mode.global,
        |mode| &mut mode.universal,
    ];
    // Historical behaviour is to go from inner to outer, which may be relevant for scopes that
    // collide with the function scope (i.e. local and global).
    let mut ret = Ok(SUCCESS);
    let mut erased = false;
    let mut set_mode = opts.set_mode;
    for scope in scopes {
        if *scope(&mut set_mode.mode) {
            let mut set_mode = set_mode;
            let mode = &mut set_mode.mode;
            mode.local = false;
            mode.function = false;
            mode.global = false;
            mode.universal = false;
            *scope(mode) = true;
            erase_in_scope(cmd, opts, parser, streams, args, set_mode, &mut ret)?;
            erased = true;
        }
    }
    if !erased {
        erase_in_scope(cmd, opts, parser, streams, args, set_mode, &mut ret)?;
    }
    ret
}

/// Return a list of new values for the variable `varname`, respecting the `opts`.
/// This handles the simple case where there are no indexes.
fn new_var_values(
    varname: &wstr,
    opts: &Options,
    args: &[&wstr],
    vars: &dyn Environment,
) -> Vec<WString> {
    let given = args.iter().copied().map(ToOwned::to_owned);
    if !opts.prepend && !opts.append {
        // Not prepending or appending.
        return given.collect();
    }
    // Note: when prepending or appending, we always use default scoping when fetching existing
    // values. For example:
    //   set --global var 1 2
    //   set --local --append var 3 4
    // This starts with the existing global variable, appends to it, and sets it locally.
    // So do not use the given variable: we must re-fetch it.
    let mut result = vars
        .get(varname)
        .map_or_else(Vec::new, |existing| existing.as_list().to_owned());

    if opts.prepend {
        result.splice(0..0, given.clone());
    }

    if opts.append {
        result.extend(given);
    }
    result
}

/// The values of `split`'s variable with each element at a position of
/// `positions` (one-based) replaced by the argument beside it, the list
/// extended with empty elements to reach it.
fn new_var_values_by_index(split: &SplitVar, positions: &[usize], args: &[&wstr]) -> Vec<WString> {
    // Inherit any existing values.
    // Note unlike the append/prepend case, we start with a variable in the same scope as we are
    // setting.
    let mut result = split
        .var
        .as_ref()
        .map_or_else(Vec::new, |var| var.as_list().to_owned());

    // For each (index, argument) pair, set the element in our `result` to the replacement string.
    // Extend the list with empty strings as needed.
    for (&position, &arg) in positions.iter().zip(args) {
        // Convert from 1-based to 0-based.
        let index = position - 1;
        // Extend as needed with empty strings.
        if index >= result.len() {
            result.resize(index + 1, WString::new());
        }
        result[index] = arg.into();
    }
    result
}

/// The positions `split`'s indexes name, each one-based and positive;
/// none, and the refusal said, where an index is not, where the values are
/// to be appended or prepended, or where the indexes and the values
/// `args` differ in number.
fn positions_named(
    cmd: &wstr,
    opts: &Options,
    split: &SplitVar,
    args: &[&wstr],
    parser: &Parser,
    streams: &mut IoStreams,
) -> Option<Vec<usize>> {
    // Indexes must be > 0. (Note split_var_and_indexes negates negative values).
    let Some(positions) = split
        .indexes
        .iter()
        .map(|&index| usize::try_from(index).ok().filter(|&position| position > 0))
        .collect::<Option<Vec<usize>>>()
    else {
        error_text!("array index out of bounds")
            .cmd(cmd)
            .full_trailer(parser)
            .finish(streams);
        return None;
    };
    // Append and prepend are disallowed.
    if opts.append || opts.prepend {
        error_text!("Cannot use --append or --prepend when assigning to a slice")
            .cmd(cmd)
            .full_trailer(parser)
            .finish(streams);
        return None;
    }

    // Argument count and index count must agree.
    if positions.len() != args.len() {
        error_format!(
            "given %d indexes but %d values",
            positions.len(),
            args.len()
        )
        .cmd(cmd)
        .finish(streams);
        return None;
    }
    Some(positions)
}

/// Set a variable.
fn set_internal(
    cmd: &wstr,
    opts: &Options,
    parser: &mut Parser,
    streams: &mut IoStreams,
    args: &[&wstr],
) -> BuiltinResult {
    let Some((&var_expr, args)) = args.split_first() else {
        error_format!(Error::MIN_ARG_COUNT, 1, 0)
            .cmd(cmd)
            .full_trailer(parser)
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    };
    let set_mode = opts.set_mode;

    let Some(split) = split_var_and_indexes(var_expr, set_mode.mode, parser.vars(), streams) else {
        builtin_print_error_trailer(parser, streams.error, cmd);
        return Err(STATUS_INVALID_ARGS);
    };

    // Is the variable valid?
    if !valid_var_name(split.varname) {
        let mut error = varname_error(cmd, split.varname);
        if let Some(pos) = split.varname.chars().position(|c| c == '=') {
            error.append_assign_to_message('\n');
            let extra = error_format!(
                "Did you mean `set %s %s`?",
                &escape(&split.varname[..pos]),
                &escape(&split.varname[pos + 1..])
            )
            .cmd(cmd)
            .said();
            error.append_assign_to_message(&extra);
        }
        error.full_trailer(parser).finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }

    let new_values = if split.indexes.is_empty() {
        // Handle the simple, common, case. Set the var to the specified values.
        new_var_values(split.varname, opts, args, parser.vars())
    } else {
        // Setting with explicit indexes like `set foo[3] ...` has additional error handling.
        let Some(positions) = positions_named(cmd, opts, &split, args, parser, streams) else {
            return Err(STATUS_INVALID_ARGS);
        };
        // Handle the uncommon case of setting specific slices of a var.
        new_var_values_by_index(&split, &positions, args)
    };

    // Set the value back in the variable stack and fire any events.
    let retval = env_set_reporting_errors(
        cmd,
        opts,
        split.varname,
        set_mode,
        new_values,
        streams,
        parser,
    );

    if retval == EnvStackSetResult::Ok {
        warn_if_uvar_shadows_global(cmd, opts, split.varname, streams, parser);
    }

    retval.into()
}

/// The set builtin creates, updates, and erases (removes, deletes) variables.
///
/// # Errors
///
/// The status of a refusal said on standard error -- options that
/// contradict each other, an invalid name or index -- or, where its
/// documentation says so, the number of variables `-q` did not find, or
/// the failure of a variable that could not be set or erased.
pub fn set(parser: &mut Parser, streams: &mut IoStreams, args: &mut [&wstr]) -> BuiltinResult {
    let Some(&cmd) = args.first() else {
        return Err(STATUS_INVALID_ARGS);
    };
    let Some((opts, optind)) = Options::parse(cmd, args, parser, streams)? else {
        return Ok(SUCCESS);
    };

    let args = &args[optind..];

    let retval = if opts.query {
        query(cmd, &opts, parser, streams, args)
    } else if opts.erase {
        erase(cmd, &opts, parser, streams, args)
    } else if opts.list {
        list(&opts, parser, streams);
        Ok(SUCCESS)
    } else if opts.show {
        show(cmd, parser, streams, args)
    } else if args.is_empty() && !(opts.append || opts.prepend) {
        list(&opts, parser, streams);
        Ok(SUCCESS)
    } else {
        set_internal(cmd, &opts, parser, streams, args)
    };

    if retval.is_ok() && opts.preserve_failure_exit_status {
        return Ok(Success {
            preserve_failure_exit_status: true,
        });
    }

    retval
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::{MalformedIndex, erased_at_indexes, set};
    use crate::builtins::shared::tests::{Answer, script};
    use crate::builtins::{STATUS_CMD_ERROR, STATUS_INVALID_ARGS, STATUS_NO_VARIABLES_GIVEN};
    use crate::env::INHERITED_VARS;
    use crate::io::{IoChain, IoStreams, OutputStream, StringOutputStream};
    use crate::prelude::*;
    use crate::tests::prelude::*;

    /// The first line `answer` wrote to standard error.
    fn first_error_line(answer: &Answer) -> &str {
        answer.error.lines().next().unwrap_or_default()
    }

    /// `script` run, its output and status.
    fn said(text: &str) -> (String, i32) {
        let answer = script(text, None);
        (answer.output, answer.status)
    }

    /// Verifies: REQ-SHELL-176. Technique: partition. Oracle: specification.
    /// `doc_src/cmds/set.rst`: a variable is set to the values given, an empty list where none is given.
    #[test]
    fn set_assigns_the_values_given_as_a_list() {
        let (output, _) = said(
            "set -g set_assigned a 'b c'; count $set_assigned; echo $set_assigned[2]; \
             set -g set_assigned; count $set_assigned; set -e set_assigned; \
             set -f set_scoped v; echo $set_scoped; set -e set_scoped",
        );
        assert_eq!(output, "2\nb c\n0\nv\n");
    }

    /// Verifies: REQ-SHELL-176, REQ-SHELL-185. Technique: partition. Oracle: specification.
    /// The lines are `tests/checks/set.fish`'s for --show; `doc_src/cmds/set.rst` names the scopes and the export and path switches.
    #[test]
    fn set_gives_the_scope_export_and_path_flags_asked() {
        let (output, _) = said(
            "set -gx set_flagged 1; set --show set_flagged; set -gu set_flagged 2; set --show set_flagged; \
             set -g --path set_flagged a:b; set --show set_flagged; set -g --unpath set_flagged c; \
             set --show set_flagged; set -e set_flagged",
        );
        assert_eq!(
            output,
            "$set_flagged: set in global scope, exported, with 1 elements\n$set_flagged[1]: |1|\n\
             $set_flagged: set in global scope, unexported, with 1 elements\n$set_flagged[1]: |2|\n\
             $set_flagged: set in global scope, unexported, a path variable with 2 elements\n\
             $set_flagged[1]: |a|\n$set_flagged[2]: |b|\n\
             $set_flagged: set in global scope, unexported, with 1 elements\n$set_flagged[1]: |c|\n"
        );
    }

    /// Verifies: REQ-SHELL-187. Technique: decision-table. Oracle: specification.
    /// `doc_src/cmds/set.rst`: a variable has one export status, one path status and one scope.
    #[test]
    fn contradicting_switches_of_one_variable_are_refused() {
        for (text, message) in [
            (
                "set -x -u set_refused 1",
                "set: cannot both export and unexport",
            ),
            (
                "set --path --unpath set_refused 1",
                "set: cannot both path and unpath",
            ),
            (
                "set -l -g set_refused 1",
                "set: scope can be only one of: universal function global local",
            ),
            ("set -q -e set_refused", "set: invalid option combination"),
            ("set -q -n", "set: invalid option combination"),
            ("set -e -n set_refused", "set: invalid option combination"),
            ("set -e -x set_refused", "set: invalid option combination"),
            ("set -S -l set_refused", "set: invalid option combination"),
            ("set -S -n", "set: invalid option combination"),
            ("set -S -x", "set: invalid option combination"),
            ("set -S -e set_refused", "set: invalid option combination"),
            ("set -e", "set: --erase: option requires an argument"),
            ("set --bogus", "set: --bogus: unknown option"),
            (
                "set --path=x a",
                "set: --path=x: option does not take an argument",
            ),
        ] {
            let answer = script(text, None);
            assert_eq!(first_error_line(&answer), message, "{text}");
            assert_eq!(answer.status, STATUS_INVALID_ARGS, "{text}");
        }
    }

    /// Verifies: REQ-SHELL-187. Technique: partition. Oracle: specification.
    /// The lines are `tests/checks/set.fish`'s, the Shell's name in place of fish's (ruling 7).
    #[test]
    fn a_shell_option_is_answered_with_the_shell_s_way() {
        let vi = script("set -o vi", None);
        assert_eq!(
            vi.error.lines().take(3).collect::<Vec<_>>(),
            [
                "aosh does not have shell options.",
                "To enable vi-mode, run `fish_vi_key_bindings`.",
                "set: -o: unknown option"
            ]
        );
        let ed = script("set -o ed", None);
        assert!(
            ed.error
                .starts_with("aosh does not have shell options.\n?\n?\n?\n"),
            "{}",
            ed.error
        );
        let other = script("set -o xtrace", None);
        assert!(
            other
                .error
                .starts_with("aosh does not have shell options.\n\nset: -o: unknown option"),
            "{}",
            other.error
        );
        let alone = script("set -o", None);
        assert!(
            alone
                .error
                .starts_with("aosh does not have shell options.\nset: -o: unknown option"),
            "{}",
            alone.error
        );
        assert_eq!(alone.status, STATUS_INVALID_ARGS);
    }

    /// Verifies: REQ-SHELL-177. Technique: partition. Oracle: specification.
    /// `doc_src/cmds/set.rst`'s -a and -p: values added after or before, both at once; the existing values are taken from any scope.
    #[test]
    fn append_and_prepend_add_values_around_the_existing_ones() {
        let (output, _) = said(
            "set -g set_around b; set -a set_around c; set -p set_around a; echo $set_around; \
             set -a -p set_around x; echo $set_around; set -a set_new y; echo $set_new; \
             set --local --append set_around z; echo $set_around; set -e set_around set_new; \
             set -e set_around",
        );
        assert_eq!(output, "a b c\nx a b c x\ny\nx a b c x z\n");
        let empty = script("set -a", None);
        assert_eq!(
            first_error_line(&empty),
            "set: expected >= 1 arguments; got 0"
        );
        assert_eq!(empty.status, STATUS_INVALID_ARGS);
    }

    /// Verifies: REQ-SHELL-178. Technique: partition, boundary. Oracle: specification.
    /// `doc_src/cmds/set.rst`: only the elements at the indexes are changed; a negative index counts from the end.
    #[test]
    fn an_assignment_at_indexes_replaces_those_elements() {
        let (output, _) = said(
            "set -g set_indexed a b c; set set_indexed[2] B; echo $set_indexed; \
             set set_indexed[-1] C; echo $set_indexed; set set_indexed[5] e; count $set_indexed; \
             echo $set_indexed[4]x; set set_indexed[1 2] 1 2; echo $set_indexed[1..2]; \
             set set_unset[2] v; echo $set_unset[2]; set -e set_indexed set_unset",
        );
        assert_eq!(output, "a B c\na B C\n5\nx\n1 2\nv\n");
    }

    /// Verifies: REQ-SHELL-178. Technique: boundary. Oracle: specification.
    /// The lines are `tests/checks/set.fish`'s: an index out of bounds, -a with an index, and a count of values that differs.
    #[test]
    fn an_assignment_at_bad_indexes_is_refused() {
        for (text, message) in [
            (
                "set -g set_bounded a; set set_bounded[0] x",
                "set: array index out of bounds",
            ),
            (
                "set -g set_bounded a; set set_bounded[-5] x",
                "set: array index out of bounds",
            ),
            (
                "set -a set_bounded[1]",
                "set: Cannot use --append or --prepend when assigning to a slice",
            ),
            (
                "set -p set_bounded[1] x",
                "set: Cannot use --append or --prepend when assigning to a slice",
            ),
            (
                "set set_bounded[1 2 3] a b",
                "set: given 3 indexes but 2 values",
            ),
            (
                "set set_bounded[1 2 3] a b c d",
                "set: given 3 indexes but 4 values",
            ),
            (
                "set set_bounded[x] a",
                "set: Invalid index starting at 'x]'",
            ),
        ] {
            let answer = script(&format!("{text}; set -e set_bounded"), None);
            assert_eq!(first_error_line(&answer), message, "{text}");
        }
    }

    /// Verifies: REQ-SHELL-176. Technique: partition. Oracle: specification.
    /// The lines are `tests/checks/set.fish`'s: an invalid name, and a hint where it holds "=".
    #[test]
    fn an_invalid_name_is_refused_with_a_hint_for_an_equals_sign() {
        let empty = script("set '' foo", None);
        assert!(
            empty.error.starts_with(
                "set: : invalid variable name: a name holds only letters, digits and underscores"
            ),
            "{}",
            empty.error
        );
        assert_eq!(empty.status, STATUS_INVALID_ARGS);
        let equals = script("set foo='ba nana'", None);
        assert_eq!(
            equals.error.lines().take(2).collect::<Vec<_>>(),
            [
                "set: foo=ba nana: invalid variable name: a name holds only letters, digits and underscores",
                "set: Did you mean `set foo 'ba nana'`?"
            ]
        );
    }

    /// Verifies: REQ-SHELL-179. Technique: syntax. Oracle: specification.
    /// `doc_src/cmds/set.rst` and `doc_src/language.rst`'s index ranges: n..m, ..m, n.., reversed ranges and negative indexes.
    #[test]
    fn an_index_expression_reads_ranges_and_negative_indexes() {
        let (output, _) = said(
            "set -g set_ranged a b c d e; set -l copy $set_ranged; \
             set -e copy[2..3]; echo $copy; set -l copy $set_ranged; set -e copy[..2]; echo $copy; \
             set -l copy $set_ranged; set -e copy[4..]; echo $copy; set -l copy $set_ranged; \
             set -e copy[3..1]; echo $copy; set -l copy $set_ranged; set -e copy[-1 1]; echo $copy; \
             set -l copy $set_ranged; set -e copy[ 2  4 ]; echo $copy; set -l copy $set_ranged; \
             set -e copy[..]; count $copy; set -l copy $set_ranged; set -e copy[2..-2]; echo $copy; \
             set -e set_ranged",
        );
        assert_eq!(output, "a d e\nc d e\na b c\nd e\nb c d\na c e\n0\na e\n");
    }

    /// Verifies: REQ-SHELL-179. Technique: syntax. Oracle: specification.
    /// The lines are `tests/checks/set.fish`'s: an index that is no number is refused where it starts.
    #[test]
    fn an_index_that_is_no_number_is_refused_where_it_starts() {
        let start = script("set -e set_undefined[x..]", None);
        assert_eq!(
            first_error_line(&start),
            "set: Invalid index starting at 'x..]'"
        );
        assert_eq!(start.status, STATUS_CMD_ERROR);
        let end = script("set -e set_undefined[..y]", None);
        assert_eq!(
            first_error_line(&end),
            "set: Invalid index starting at 'y]'"
        );
        let said = MalformedIndex {
            rest: L!("q]").to_owned(),
        }
        .said();
        assert_eq!(said, "set: Invalid index starting at 'q]'\n\n\n");
    }

    /// Verifies: REQ-SHELL-180. Technique: partition. Oracle: specification.
    /// `doc_src/cmds/set.rst`'s -e: erased in each scope given; status non-zero where a variable did not exist.
    #[test]
    fn erase_removes_the_variable_in_each_scope_given() {
        let (output, _) = said(
            "set -g set_erased 1; set -e set_erased; set -q set_erased; echo $status; \
             set -e set_never; echo $status; set -g set_both g; set -l set_both l; \
             set -e -l -g set_both; set -q set_both; echo $status; set -e set_never[1]; echo $status",
        );
        assert_eq!(output, "1\n4\n1\n1\n");
        let invalid = script("set -e 'a b'", None);
        assert!(
            invalid
                .error
                .starts_with("set: a b: invalid variable name:"),
            "{}",
            invalid.error
        );
        assert_eq!(invalid.status, STATUS_INVALID_ARGS);
        let assigned = script("set -g status 5", None);
        assert_eq!(
            first_error_line(&assigned),
            "set: Tried to change the read-only variable 'status'"
        );
        assert_eq!(assigned.status, 1);
        let read_only = script("set -e status", None);
        assert_eq!(
            first_error_line(&read_only),
            "set: Tried to change the read-only variable 'status'"
        );
        assert_eq!(read_only.status, 1);
        let scoped = script("set -e -g set_never_scoped[z]", None);
        assert_eq!(
            first_error_line(&scoped),
            "set: Invalid index starting at 'z]'"
        );
        assert_eq!(scoped.status, STATUS_CMD_ERROR);
    }

    /// Verifies: REQ-SHELL-180. Technique: boundary. Oracle: specification.
    /// `doc_src/cmds/set.rst`: the elements at the one-based indexes given are erased, each once; others are kept.
    #[test]
    fn erasing_at_indexes_removes_each_named_element_once() {
        let values = |items: &[&str]| {
            items
                .iter()
                .copied()
                .map(WString::from_str)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            erased_at_indexes(values(&["a", "b", "c"]), vec![1, 3, 3, -1, 0, 9]),
            values(&["b"])
        );
        assert_eq!(
            erased_at_indexes(values(&["a", "b"]), vec![]),
            values(&["a", "b"])
        );
    }

    /// Verifies: REQ-SHELL-181. Technique: partition, boundary. Oracle: specification.
    /// `doc_src/cmds/set.rst`'s -q: the status counts the names and slots not defined, 255 where none is given.
    #[test]
    fn query_counts_what_is_not_defined() {
        let (output, _) = said(
            "set -g set_queried x y; set -q set_queried set_nothing set_none; echo $status; \
             set -q set_queried[1] set_queried[3] set_queried[0] set_queried[-1]; echo $status; \
             set -q set_queried[-10..1]; echo $status; set -q; echo $status; set -e set_queried",
        );
        assert_eq!(output, format!("2\n2\n8\n{STATUS_NO_VARIABLES_GIVEN}\n"));
        let malformed = script("set -q set_queried[x]", None);
        assert_eq!(
            first_error_line(&malformed),
            "set: Invalid index starting at 'x]'"
        );
        assert_eq!(malformed.status, STATUS_CMD_ERROR);
    }

    /// Verifies: REQ-SHELL-183. Technique: partition, boundary. Oracle: specification.
    /// `doc_src/cmds/set.rst`: names and values in sorted order, -n the names alone, long values abbreviated unless -L.
    #[test]
    fn listing_writes_names_and_values_and_shortens_long_ones() {
        let long = "x".repeat(70);
        let answer = script(
            &format!(
                "set -g set_listed_b two; set -g set_listed_a one; set -g set_listed_long {long}; set; set -e set_listed_a set_listed_b set_listed_long"
            ),
            None,
        );
        let listed: Vec<&str> = answer
            .output
            .lines()
            .filter(|line| line.starts_with("set_listed"))
            .collect();
        let shortened = format!("set_listed_long {}\u{2026}", "x".repeat(60));
        assert_eq!(
            listed,
            ["set_listed_a one", "set_listed_b two", shortened.as_str()]
        );
        let whole = script(
            &format!("set -g set_listed_long {long}; set -L; set -e set_listed_long"),
            None,
        );
        assert!(
            whole
                .output
                .lines()
                .any(|line| line == format!("set_listed_long {long}")),
            "{}",
            whole.output
        );
        let names = script(
            "set -g set_listed_name 1; set -n; set -e set_listed_name",
            None,
        );
        assert!(
            names.output.lines().any(|line| line == "set_listed_name"),
            "{}",
            names.output
        );
        let scoped = script(
            "set -l set_listed_local 1; set -l; set --names --global",
            None,
        );
        assert!(
            scoped
                .output
                .lines()
                .any(|line| line == "set_listed_local 1"),
            "{}",
            scoped.output
        );
        assert!(
            !scoped.output.lines().any(|line| line == "set_listed_local"),
            "{}",
            scoped.output
        );
    }

    /// Verifies: REQ-SHELL-183. Technique: boundary. Oracle: specification.
    /// `doc_src/cmds/set.rst`: a long value is abbreviated in the listing, $history's items too.
    #[test]
    fn the_history_is_listed_newest_first_and_abbreviated() {
        // Given and emptied again within the script, which holds the tests'
        // serial lock: the private history is the whole process's.
        let items: Vec<String> = (0..12)
            .map(|number| format!("'echo item{number:02}'"))
            .collect();
        let answer = script(
            &format!(
                "set -g fish_history ''; builtin history clear; builtin history append {}; set; \
                 builtin history clear; set -e fish_history",
                items.join(" ")
            ),
            None,
        );
        let line = answer
            .output
            .lines()
            .find(|line| line.starts_with("history "))
            .unwrap_or_default()
            .to_owned();
        assert!(
            line.starts_with("history 'echo item11' 'echo item10' "),
            "{line}"
        );
        assert!(line.ends_with('\u{2026}'), "{line}");
        assert_eq!(line.chars().count(), "history ".len() + 61, "{line}");
    }

    /// Verifies: REQ-SHELL-185. Technique: partition. Oracle: specification.
    /// The lines are `tests/checks/set.fish`'s for --show.
    #[test]
    fn show_describes_each_scope_a_variable_is_set_in() {
        let (output, _) = said(
            "set -g set_shown goodbye \"and don't come back\"; set -l set_shown; set -U set_shown hello; \
             set --show set_shown; set -e -U set_shown; set -e -g set_shown; set -g semiempty ''; \
             set --show semiempty; set -e semiempty",
        );
        assert_eq!(
            output,
            "$set_shown: set in local scope, unexported, with 0 elements\n\
             $set_shown: set in global scope, unexported, with 2 elements\n\
             $set_shown[1]: |goodbye|\n$set_shown[2]: |and don't come back|\n\
             $set_shown: set in universal scope, unexported, with 1 elements\n$set_shown[1]: |hello|\n\
             $semiempty: set in global scope, unexported, with 1 elements\n$semiempty[1]: ||\n"
        );
    }

    /// Verifies: REQ-SHELL-185. Technique: boundary. Oracle: specification.
    /// `doc_src/cmds/set.rst`'s --show, with fish 4.10.0's bound kept (M24.47): a list longer than 100 elements shows its first and last 50, an ellipsis between.
    #[test]
    fn show_elides_the_middle_of_a_long_list() {
        let numbers = |count: usize| {
            (1..=count)
                .map(|number| number.to_string())
                .collect::<Vec<_>>()
                .join(" ")
        };
        let answer = script(
            &format!(
                "set -g set_long {}; set -S set_long; set -e set_long",
                numbers(101)
            ),
            None,
        );
        let lines: Vec<&str> = answer.output.lines().collect();
        assert_eq!(
            lines[0],
            "$set_long: set in global scope, unexported, with 101 elements"
        );
        assert_eq!(lines[50], "$set_long[50]: |50|");
        assert_eq!(lines[51], "\u{22EF}");
        assert_eq!(lines[52], "$set_long[52]: |52|");
        assert_eq!(lines.len(), 1 + 50 + 1 + 50);
        let hundred = script(
            &format!(
                "set -g set_long {}; set -S set_long; set -e set_long",
                numbers(100)
            ),
            None,
        );
        assert_eq!(hundred.output.lines().count(), 101);
    }

    /// Verifies: REQ-SHELL-185. Technique: partition. Oracle: specification.
    /// The lines are `tests/checks/set.fish`'s: --show refuses invalid names and slices; a read-only variable is marked.
    #[test]
    fn show_refuses_names_and_slices_and_marks_what_is_read_only() {
        let invalid = script("set --show 'argle bargle'", None);
        assert!(invalid.error.starts_with("set: argle bargle: invalid variable name: a name holds only letters, digits and underscores"), "{}", invalid.error);
        assert_eq!(invalid.status, STATUS_INVALID_ARGS);
        let slice = script("set --show array[1]", None);
        assert_eq!(
            first_error_line(&slice),
            "set: `set --show` does not allow slices with the var names"
        );
        assert_eq!(slice.status, STATUS_CMD_ERROR);
        let read_only = script("set --show PWD", None);
        assert!(
            read_only
                .output
                .lines()
                .next()
                .unwrap_or_default()
                .ends_with(" (read-only)"),
            "{}",
            read_only.output
        );
    }

    /// Verifies: REQ-SHELL-185. Technique: partition. Oracle: specification.
    /// `doc_src/cmds/set.rst`'s --show: every variable without names, and the value a variable was inherited with.
    #[test]
    fn show_without_names_describes_every_variable_and_its_inherited_value() {
        let probe = L!("SET_INHERITED_PROBE");
        let inherited = INHERITED_VARS
            .get_or_init(|| HashMap::from([(probe.to_owned(), L!("from outside").to_owned())]));
        let answer = script(
            "set -gx SET_INHERITED_PROBE inside; set -S; set -e SET_INHERITED_PROBE",
            None,
        );
        assert!(answer.output.contains("$SET_INHERITED_PROBE: set in global scope, exported, with 1 elements\n$SET_INHERITED_PROBE[1]: |inside|\n"), "{}", answer.output);
        assert!(!answer.output.contains("$history:"), "{}", answer.output);
        assert!(
            inherited.contains_key(probe),
            "no other test sets the inherited variables"
        );
        assert!(
            answer
                .output
                .contains("$SET_INHERITED_PROBE: originally inherited as |from outside|\n"),
            "{}",
            answer.output
        );
        let named = script("set -S SET_INHERITED_PROBE", None);
        assert_eq!(
            named.output,
            "$SET_INHERITED_PROBE: originally inherited as |from outside|\n"
        );
    }

    /// Verifies: REQ-SHELL-189. Technique: partition. Oracle: specification.
    /// `doc_src/cmds/set.rst`'s exit status: an assignment passes the status along; -h asks the help.
    #[test]
    fn an_assignment_keeps_the_status_before_it() {
        let (output, _) = said(
            "false; set set_kept bar; echo $status; true; set set_kept banana (false); echo $status; \
             set -h; echo $status; set -e set_kept",
        );
        assert_eq!(
            output,
            format!("1\n1\n{}0\n", crate::builtins::page("set").text)
        );
    }

    /// Verifies: REQ-SHELL-189. Technique: partition. Oracle: specification.
    /// `doc_src/cmds/set.rst`'s --no-event: no variable event is fired, setting or erasing.
    #[test]
    fn no_event_fires_no_variable_event() {
        let Answer {
            output,
            error: standard_error,
            ..
        } = script(
            "function set_watcher --on-variable set_watched; set -ga set_heard $argv[2]; end; \
             set -g set_watched 1; set -e set_watched; set -g --no-event set_watched 2; \
             set -e --no-event set_watched; set -g set_watched 1 2; set -e set_watched[1]; \
             set -e set_watched; functions -e set_watcher; echo $set_heard; set -e set_heard",
            None,
        );
        assert_eq!(output, "SET ERASE SET SET ERASE\n", "{standard_error}");
    }

    /// Verifies: REQ-SHELL-176. Technique: partition. Oracle: specification.
    /// `doc_src/cmds/set.rst`'s -U: a warning where a global of the name shadows the universal set in an interactive shell.
    #[test]
    fn an_interactive_universal_shadowed_by_a_global_is_warned_of() {
        let _serial = serial();
        test_init();
        let mut parser = TestParser::new();
        let _interactive = parser.push_scope(|scope| scope.is_interactive = true);
        parser.eval(L!("set -g set_shadowed 1"), &IoChain::new());
        let mut output = OutputStream::String(StringOutputStream::new());
        let mut error = OutputStream::String(StringOutputStream::new());
        let chain = IoChain::new();
        let mut streams = IoStreams::new(&mut output, &mut error, &chain);
        let mut argv = [L!("set"), L!("-U"), L!("set_shadowed"), L!("2")];
        let _ = set(&mut parser, &mut streams, &mut argv);
        assert_eq!(
            error.contents(),
            "set: successfully set universal 'set_shadowed'; but a global by that name shadows it\n"
        );
        parser.eval(
            L!("set -e -U set_shadowed; set -e -g set_shadowed"),
            &IoChain::new(),
        );
        let mut nameless: [&wstr; 0] = [];
        let mut streams = IoStreams::new(&mut output, &mut error, &chain);
        assert_eq!(
            set(&mut parser, &mut streams, &mut nameless),
            Err(STATUS_INVALID_ARGS)
        );
    }
}
