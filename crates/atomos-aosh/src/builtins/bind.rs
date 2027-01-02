// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/bind.rs`; split by concern without
//! `unwrap`, `assert!` or `panic!`, its names by atomos's rules and its tests
//! added.
//!
//! The `bind` builtin: adds, lists and erases key bindings by mode and
//! level (preset or user), and lists the named keys, the special input
//! functions and the modes (`doc_src/cmds/bind.rst`).

use std::sync::MutexGuard;

use atomos_aosh_common::{EscapeFlags, EscapeStringStyle, escape, escape_string};
use atomos_aosh_widestring::bytes2wcstring;

use super::prelude::*;
use crate::{
    builtins::Error,
    common::valid_var_name,
    error_format, error_text,
    highlight::{colourise, highlight_and_colourise, highlight_shell},
    input::{Binding, BindingSet, KeyNameStyle, bindings, input_function_get_names},
    key::{
        self, KEY_NAMES, Key, MAX_FUNCTION_KEY, Modifiers, char_to_symbol, function_key, parse_keys,
    },
};

/// The mode a binding is in where none is named.
const DEFAULT_BIND_MODE: &wstr = L!("default");

/// The name the command's messages carry.
const CMD: &wstr = L!("bind");

/// What `bind` does with its keys.
enum BindMode {
    Insert,
    Erase,
    KeyNames,
    FunctionNames,
}

/// What `bind` was asked to do.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each field is one switch of the command line, set apart from the others"
)]
struct Options {
    all: bool,
    list_modes: bool,
    print_help: bool,
    silent: bool,
    have_user: bool,
    user: bool,
    have_preset: bool,
    preset: bool,
    mode: BindMode,
    bind_mode: Option<WString>,
    sets_bind_mode: Option<WString>,
    colour: Colour,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            all: false,
            list_modes: false,
            print_help: false,
            silent: false,
            have_user: false,
            user: false,
            have_preset: false,
            preset: false,
            mode: BindMode::Insert,
            bind_mode: None,
            sets_bind_mode: None,
            colour: Colour::default(),
        }
    }
}

/// One run of `bind`, over the process's bindings.
struct BuiltinBind {
    /// The bindings' lock, held for the whole run: nothing it calls may run
    /// a script of the Shell or take the lock again.
    bindings: MutexGuard<'static, BindingSet>,
    opts: Options,
}

/// The command that adds `bind`, with its key sequence `seq`, as `bind`
/// lists it: its level, its modes, its keys and its commands, one line.
fn command_line(seq: &[Key], user: bool, bind: &Binding) -> WString {
    let mut out = WString::new();

    out.push_str("bind");

    // Append the mode flags if applicable.
    if !user {
        out.push_str(" --preset");
    }
    if bind.mode != DEFAULT_BIND_MODE {
        out.push_str(" -M ");
        out.push_utfstr(&escape(&bind.mode));
    }

    if let Some(sets_mode) = bind.sets_mode.as_ref().filter(|&sets| *sets != bind.mode) {
        out.push_str(" -m ");
        out.push_utfstr(&escape(sets_mode));
    }

    out.push(' ');
    // A raw sequence lists as the bytes a terminal sends: each key alone or
    // with alt, an escape before it. A key with any other modifier (a
    // control character read as ctrl, with alt from an escape before it)
    // lists by its name, so that the listing binds the same keys again.
    let raw = bind.key_name_style == KeyNameStyle::RawEscapeSequence
        && seq
            .iter()
            .all(|key| key.modifiers.is_none() || key.modifiers == Modifiers::ALT);
    match bind.key_name_style {
        KeyNameStyle::RawEscapeSequence if raw => {
            for (index, key) in seq.iter().enumerate() {
                if key.modifiers == Modifiers::ALT {
                    out.push_utfstr(&char_to_symbol('\x1b', index == 0));
                    let codepoint = if key.codepoint == key::ESCAPE {
                        '\x1b'
                    } else {
                        key.codepoint
                    };
                    out.push_utfstr(&char_to_symbol(codepoint, false));
                } else {
                    out.push_utfstr(&char_to_symbol(key.codepoint, index == 0));
                }
            }
        }
        KeyNameStyle::Normal | KeyNameStyle::RawEscapeSequence => {
            for (index, key) in seq.iter().enumerate() {
                if index != 0 {
                    out.push(key::KEY_SEPARATOR);
                }
                out.push_utfstr(&WString::from(*key));
            }
            if seq.is_empty() {
                out.push_str("''");
            }
        }
    }

    // Now show the list of commands.
    for command in &bind.commands {
        out.push(' ');
        out.push_utfstr(&escape(command));
    }

    out.push('\n');
    out
}

/// The keys `seq` names, or none after saying why they cannot be read.
fn keys_of(streams: &mut IoStreams, seq: &wstr) -> Option<Vec<Key>> {
    match parse_keys(seq) {
        Ok(keys) => Some(keys),
        Err(error) => {
            Error::new(error).cmd(CMD).finish(streams);
            None
        }
    }
}

/// Prints every named key, sorted.
fn key_names(streams: &mut IoStreams) {
    let function_keys: Vec<WString> = (1..=MAX_FUNCTION_KEY)
        .map(|number| WString::from(Key::from_raw(function_key(number))))
        .collect();
    let mut keys: Vec<&wstr> = KEY_NAMES
        .iter()
        .map(|(_encoding, name)| *name)
        .chain(function_keys.iter().map(WString::as_utfstr))
        .collect();
    keys.sort_unstable();
    for name in keys {
        streams.out.appendln(name);
    }
}

/// Prints every special input function.
fn function_names(streams: &mut IoStreams) {
    for name in input_function_get_names() {
        streams.out.appendln(name);
    }
}

impl BuiltinBind {
    /// A run that holds the bindings' lock.
    fn new() -> Self {
        Self {
            bindings: bindings(),
            opts: Options::default(),
        }
    }

    /// Lists the bindings of the key sequence `seq` at one level, in
    /// `bind_mode` or, for none, in every mode; false where there is none.
    fn list_one(
        &self,
        seq: &[Key],
        bind_mode: Option<&wstr>,
        user: bool,
        parser: &mut Parser,
        streams: &mut IoStreams,
    ) -> bool {
        let results = self.bindings.get(seq, bind_mode, user);
        for bind in &results {
            let out = command_line(seq, user, bind);
            if self.opts.colour.enabled(streams) {
                streams.out.append(&bytes2wcstring(&highlight_and_colourise(
                    &out,
                    &mut parser.context(),
                )));
            } else {
                streams.out.append(&out);
            }
        }
        !results.is_empty()
    }

    /// Lists the bindings of `seq` at the preset level, then at the user's,
    /// as asked; false only where neither has one.
    fn list_one_user_andor_preset(
        &self,
        seq: &[Key],
        bind_mode: Option<&wstr>,
        parser: &mut Parser,
        streams: &mut IoStreams,
    ) -> bool {
        let mut listed = false;
        if self.opts.preset {
            listed |= self.list_one(seq, bind_mode, false, parser, streams);
        }
        if self.opts.user {
            listed |= self.list_one(seq, bind_mode, true, parser, streams);
        }
        listed
    }

    /// Lists every binding of one level, in `bind_mode` or in every mode,
    /// each run of bindings from one file under a line naming it.
    fn list(
        &self,
        bind_mode: Option<&wstr>,
        user: bool,
        parser: &mut Parser,
        streams: &mut IoStreams,
    ) {
        let mut current_file = None;
        for binding in self.bindings.get_names(user) {
            if bind_mode.is_some_and(|mode| mode != binding.mode) {
                continue;
            }
            let definition_file = self
                .bindings
                .get(&binding.seq, bind_mode, user)
                .first()
                .copied()
                .and_then(|found| found.definition_file.as_ref());
            if let Some(file) = definition_file.filter(|&file| Some(file) != current_file) {
                let header = sprintf!("# Defined in %s:\n", &**file);
                if streams.out_is_redirected {
                    streams.out.append(&header);
                } else {
                    let mut colours = Vec::new();
                    highlight_shell(&header, &mut colours, &mut parser.context(), false, None);
                    let coloured = colourise(&header, &colours, parser.vars());
                    streams.out.append(&bytes2wcstring(&coloured));
                }
                current_file = Some(file);
            }
            self.list_one(&binding.seq, Some(&binding.mode), user, parser, streams);
        }
    }

    /// Adds the binding of the key sequence `seq` to `commands`, in the
    /// options' mode and level; false where `seq` cannot be read.
    fn add(
        &mut self,
        seq: &wstr,
        commands: &[&wstr],
        parser: &Parser,
        streams: &mut IoStreams,
    ) -> bool {
        let Some(keys) = keys_of(streams, seq) else {
            return false;
        };
        let key_name_style = if seq.len() > 2 && seq.char_at(0) == '\x1b' {
            KeyNameStyle::RawEscapeSequence
        } else {
            KeyNameStyle::Normal
        };
        let mode = self
            .opts
            .bind_mode
            .clone()
            .unwrap_or_else(|| DEFAULT_BIND_MODE.to_owned());
        self.bindings.add(
            keys,
            key_name_style,
            commands.iter().map(|&command| command.to_owned()).collect(),
            mode,
            self.opts.sets_bind_mode.clone(),
            self.opts.user,
            parser.current_filename(),
        );
        true
    }

    /// Erases the bindings of each key sequence of `seqs` in the options'
    /// mode (the default one where none is named), or, `--all`, every
    /// binding of the mode or of every mode, at one level; false where a
    /// sequence cannot be read.
    fn erase(&mut self, seqs: &[&wstr], user: bool, streams: &mut IoStreams) -> bool {
        let bind_mode = self.opts.bind_mode.as_deref();
        if self.opts.all {
            self.bindings.clear(bind_mode, user);
            return true;
        }
        let bind_mode = bind_mode.unwrap_or(DEFAULT_BIND_MODE);
        for seq in seqs {
            let Some(keys) = keys_of(streams, seq) else {
                return false;
            };
            self.bindings.erase(&keys, bind_mode, user);
        }
        true
    }

    /// Adds a binding, or lists the bindings of one key sequence or of
    /// every one, as the count of `args` (keys, then commands) says; false
    /// where the run fails.
    fn insert(&mut self, args: &[&wstr], parser: &mut Parser, streams: &mut IoStreams) -> bool {
        if args.len() < 2 {
            // If we get both or neither preset/user, we list both.
            if !self.opts.have_preset && !self.opts.have_user {
                self.opts.preset = true;
                self.opts.user = true;
            }
        } else if self.opts.have_preset && self.opts.have_user {
            // Inserting both on the other hand makes no sense.
            error_format!(Error::COMBO_EXCLUSIVE, "--preset", "--user")
                .cmd(CMD)
                .finish(streams);
            return false;
        }

        match args {
            [] => {
                // The presets first, then the user's, each level grouped.
                let bind_mode = self.opts.bind_mode.as_deref();
                if self.opts.preset {
                    self.list(bind_mode, false, parser, streams);
                }
                if self.opts.user {
                    self.list(bind_mode, true, parser, streams);
                }
                true
            }
            [seq] => {
                let Some(keys) = keys_of(streams, seq) else {
                    return false;
                };
                let bind_mode = self.opts.bind_mode.as_deref();
                if self.list_one_user_andor_preset(&keys, bind_mode, parser, streams) {
                    return true;
                }
                if !self.opts.silent {
                    say_unbound(streams, seq, &keys);
                }
                false
            }
            [seq, commands @ ..] => self.add(seq, commands, parser, streams),
        }
    }

    /// Lists every bind mode, of either level, sorted and once.
    fn list_modes(&self, streams: &mut IoStreams) {
        let mut modes: Vec<WString> = self
            .bindings
            .get_names(true)
            .into_iter()
            .chain(self.bindings.get_names(false))
            .map(|name| name.mode)
            .collect();
        modes.sort_unstable();
        modes.dedup();
        for mode in modes {
            streams.out.appendln(&mode);
        }
    }

    /// Runs `bind` with its arguments.
    fn run(
        &mut self,
        parser: &mut Parser,
        streams: &mut IoStreams,
        argv: &mut [&wstr],
    ) -> BuiltinResult {
        let optind = parse_cmd_opts(parser, streams, &mut self.opts, argv)?;

        if self.opts.list_modes {
            self.list_modes(streams);
            return Ok(SUCCESS);
        }
        if self.opts.print_help {
            builtin_print_help(parser, streams, CMD);
            return Ok(SUCCESS);
        }

        // Default to user mode
        if !self.opts.have_preset && !self.opts.have_user {
            self.opts.user = true;
        }

        let operands = &argv[optind..];
        let done = match self.opts.mode {
            // If we get both, we erase both.
            BindMode::Erase => {
                (!self.opts.user || self.erase(operands, true, streams))
                    && (!self.opts.preset || self.erase(operands, false, streams))
            }
            BindMode::Insert => self.insert(operands, parser, streams),
            BindMode::KeyNames => {
                key_names(streams);
                true
            }
            BindMode::FunctionNames => {
                function_names(streams);
                true
            }
        };
        done.then_some(SUCCESS).ok_or(STATUS_CMD_ERROR)
    }
}

/// Says that the key sequence `seq`, read as `keys`, has no binding.
fn say_unbound(streams: &mut IoStreams, seq: &wstr, keys: &[Key]) {
    if let [key] = keys {
        error_format!("No binding found for key '%s'", key)
            .cmd(CMD)
            .finish(streams);
    } else {
        let escaped = escape_string(
            seq,
            EscapeStringStyle::Script(EscapeFlags {
                no_printables: true,
                ..Default::default()
            }),
        );
        error_format!("No binding found for key sequence '%s'", escaped)
            .cmd(CMD)
            .finish(streams);
    }
}

/// Refuses a mode's name that is no valid variable name.
fn checked_mode_name(streams: &mut IoStreams, mode_name: &wstr) -> Result<(), ErrorCode> {
    if valid_var_name(mode_name) {
        return Ok(());
    }
    error_format!(Error::BIND_MODE, mode_name)
        .cmd(CMD)
        .finish(streams);
    Err(STATUS_INVALID_ARGS)
}

/// Reads the options of `bind` into `opts`, and answers where the keys
/// begin.
fn parse_cmd_opts(
    parser: &Parser,
    streams: &mut IoStreams,
    opts: &mut Options,
    argv: &mut [&wstr],
) -> Result<usize, ErrorCode> {
    let short_options = L!("aehkKfM:Lm:s");
    let long_options: &[WOption] = &[
        wopt(L!("all"), NoArgument, 'a'),
        wopt(L!("erase"), NoArgument, 'e'),
        wopt(L!("function-names"), NoArgument, 'f'),
        wopt(L!("help"), NoArgument, 'h'),
        wopt(L!("key"), NoArgument, 'k'),
        wopt(L!("key-names"), NoArgument, 'K'),
        wopt(L!("list-modes"), NoArgument, 'L'),
        wopt(L!("mode"), RequiredArgument, 'M'),
        wopt(L!("preset"), NoArgument, 'p'),
        wopt(L!("sets-mode"), RequiredArgument, 'm'),
        wopt(L!("silent"), NoArgument, 's'),
        wopt(L!("user"), NoArgument, 'u'),
        wopt(L!("color"), RequiredArgument, COLOUR_OPTION_CHAR),
    ];

    let mut w = WGetopter::new(short_options, long_options, argv);
    while let Some(c) = w.next_opt() {
        match (c, w.woptarg) {
            ('a', _) => opts.all = true,
            ('e', _) => opts.mode = BindMode::Erase,
            ('f', _) => opts.mode = BindMode::FunctionNames,
            ('h', _) => opts.print_help = true,
            ('k', _) => {
                error_text!(
                    "the -k/--key syntax is no longer supported. See `bind --help` and `bind --key-names`"
                )
                .cmd(CMD)
                .finish(streams);
                return Err(STATUS_INVALID_ARGS);
            }
            ('K', _) => opts.mode = BindMode::KeyNames,
            ('L', _) => {
                opts.list_modes = true;
                return Ok(w.wopt_index);
            }
            ('M', Some(applicable_mode)) => {
                checked_mode_name(streams, applicable_mode)?;
                opts.bind_mode = Some(applicable_mode.to_owned());
            }
            ('m', Some(new_mode)) => {
                checked_mode_name(streams, new_mode)?;
                opts.sets_bind_mode = Some(new_mode.to_owned());
            }
            ('p', _) => {
                opts.have_preset = true;
                opts.preset = true;
            }
            ('s', _) => opts.silent = true,
            ('u', _) => {
                opts.have_user = true;
                opts.user = true;
            }
            (COLOUR_OPTION_CHAR, Some(when)) => {
                opts.colour = Colour::read(streams, CMD, when)?;
            }
            (':', _) => {
                builtin_missing_argument(parser, streams, CMD, None, argv[w.wopt_index - 1], true);
                return Err(STATUS_INVALID_ARGS);
            }
            (';', _) => {
                builtin_unexpected_argument(parser, streams, CMD, argv[w.wopt_index - 1], true);
                return Err(STATUS_INVALID_ARGS);
            }
            // The reader answers every other option with '?', and gives each
            // option that takes an argument its argument whenever it answers
            // with it.
            _ => {
                builtin_unknown_option(parser, streams, CMD, argv[w.wopt_index - 1], true);
                return Err(STATUS_INVALID_ARGS);
            }
        }
    }
    Ok(w.wopt_index)
}

/// Runs `bind`: adds, lists or erases key bindings, or lists the named
/// keys, the special input functions or the modes.
///
/// # Errors
///
/// 1 where a key sequence cannot be read, one to list has no binding, or
/// `--preset` and `--user` are both given to add one; 2 for a refused
/// option, the old `-k`, or an invalid mode name.
pub fn bind(parser: &mut Parser, streams: &mut IoStreams, args: &mut [&wstr]) -> BuiltinResult {
    BuiltinBind::new().run(parser, streams, args)
}

#[cfg(test)]
mod tests {
    use crate::builtins::tests::ran;

    mod bindings {
        use super::ran;

        /// Verifies: REQ-SHELL-41. Technique: partition. Oracle: specification.
        #[test]
        fn added_bindings_are_listed_by_mode_and_key_as_commands() {
            let ran = ran(
                "bind -M g3_add tab 'echo banana'; bind -M g3_add -m g3_next ctrl-x,ctrl-a,x 'echo foo' repaint; \
                 bind -M g3_add -m g3_add alt-f forward-word; bind -M g3_add '' self-insert; \
                 bind -M g3_add; bind -M g3_add alt-f; bind -e -a -M g3_add",
            );
            assert_eq!(
                ran.output,
                "bind -M g3_add tab 'echo banana'\n\
                 bind -M g3_add -m g3_next ctrl-x,ctrl-a,x 'echo foo' repaint\n\
                 bind -M g3_add alt-f forward-word\n\
                 bind -M g3_add '' self-insert\n\
                 bind -M g3_add alt-f forward-word\n"
            );
            assert_eq!((ran.errors.as_str(), ran.status), ("", 0));
        }

        /// Verifies: REQ-SHELL-384. Technique: partition. Oracle: relation.
        #[test]
        fn a_listing_read_back_makes_the_same_bindings() {
            let ran = ran(
                "bind -M g3_round \\e\\[1x 'echo raw'; bind -M g3_round \\cx\\cax 'echo legacy'; \
                 bind -M g3_round \\e\\cx 'echo both'; \
                 bind --preset -M g3_round enter execute; \
                 set -l g3_old (bind --user -M g3_round; bind --preset -M g3_round); \
                 bind -e -a -M g3_round; bind -e -a --preset -M g3_round; \
                 for line in $g3_old; eval $line; end; \
                 set -l g3_new (bind --user -M g3_round; bind --preset -M g3_round); \
                 test \"$g3_old\" = \"$g3_new\"; and echo same; string join \\n -- $g3_new; \
                 bind -e -a -M g3_round; bind -e -a --preset -M g3_round",
            );
            assert_eq!(
                ran.output,
                "same\nbind -M g3_round \\e\\[1x 'echo raw'\n\
                 bind -M g3_round ctrl-x,ctrl-a,x 'echo legacy'\n\
                 bind -M g3_round ctrl-alt-x 'echo both'\n\
                 bind --preset -M g3_round enter execute\n"
            );
        }

        /// Verifies: REQ-SHELL-383. Technique: decision-table. Oracle: specification.
        #[test]
        fn preset_and_user_levels_are_listed_and_erased_apart() {
            let ran = ran(
                "bind --preset -M g3_level ctrl-q 'echo preset'; bind -M g3_level ctrl-q 'echo user'; \
                 bind -M g3_level ctrl-q; bind --user -M g3_level; bind --preset -M g3_level; \
                 bind --erase -M g3_level ctrl-q; bind -M g3_level ctrl-q; \
                 bind --erase --user --preset -M g3_level ctrl-q; bind -M g3_level ctrl-q; echo $status",
            );
            assert_eq!(
                ran.output,
                "bind --preset -M g3_level ctrl-q 'echo preset'\n\
                 bind -M g3_level ctrl-q 'echo user'\n\
                 bind -M g3_level ctrl-q 'echo user'\n\
                 bind --preset -M g3_level ctrl-q 'echo preset'\n\
                 bind --preset -M g3_level ctrl-q 'echo preset'\n1\n"
            );
            assert_eq!(ran.errors, "bind: No binding found for key 'ctrl-q'\n");
        }

        /// Verifies: REQ-SHELL-41. Technique: partition. Oracle: specification.
        #[test]
        fn a_key_is_listed_from_every_mode_where_no_mode_is_named() {
            let ran = ran(
                "bind -M g3_one ctrl-g 'echo one'; bind -M g3_two ctrl-g 'echo two'; \
                 bind ctrl-g | string match '*g3_*'; bind -e -a -M g3_one; bind -e -a -M g3_two",
            );
            assert_eq!(
                ran.output,
                "bind -M g3_one ctrl-g 'echo one'\nbind -M g3_two ctrl-g 'echo two'\n"
            );
        }

        /// Verifies: REQ-SHELL-41. Technique: partition. Oracle: specification.
        #[test]
        fn bindings_from_a_file_are_listed_under_its_name() {
            let directory = atomos_aosh_tempfile::new_dir().expect("a directory");
            let path = directory.path().join("g3_bindings.fish");
            std::fs::write(&path, "bind -M g3_file ctrl-o 'echo filed'\n").expect("a script");
            let path = path.to_str().expect("UTF-8");
            let ran = ran(&format!(
                "source {path}; bind -M g3_file; bind -M g3_file --color=always | string match -q '*filed*'; \
                 echo $status; bind -e -a -M g3_file"
            ));
            assert_eq!(
                ran.output,
                format!("# Defined in {path}:\nbind -M g3_file ctrl-o 'echo filed'\n0\n")
            );
        }

        /// Verifies: REQ-SHELL-41. Technique: partition. Oracle: specification.
        #[test]
        fn silent_says_nothing_of_an_unbound_key() {
            let ran =
                ran("bind -s -M g3_silent ctrl-z; echo $status; bind -M g3_silent ctrl-x,ctrl-y");
            assert_eq!(ran.output, "1\n");
            assert_eq!(
                ran.errors,
                "bind: No binding found for key sequence 'ctrl-x,ctrl-y'\n"
            );
        }
    }

    mod lists {
        use super::ran;

        /// Verifies: REQ-SHELL-42. Technique: partition. Oracle: specification.
        #[test]
        fn key_names_lists_the_documented_named_keys_sorted() {
            let ran = ran("bind --key-names");
            let names: Vec<&str> = ran.output.lines().collect();
            let mut sorted = names.clone();
            sorted.sort_unstable();
            assert_eq!(names, sorted);
            for documented in [
                "up",
                "down",
                "left",
                "right",
                "backspace",
                "comma",
                "delete",
                "end",
                "enter",
                "escape",
                "f1",
                "f12",
                "home",
                "insert",
                "menu",
                "minus",
                "pageup",
                "pagedown",
                "printscreen",
                "space",
                "tab",
            ] {
                assert!(names.contains(&documented), "{documented} in {names:?}");
            }
        }

        /// Verifies: REQ-SHELL-42. Technique: partition. Oracle: specification.
        #[test]
        fn function_names_lists_the_special_input_functions() {
            let ran = ran("bind --function-names");
            let names: Vec<&str> = ran.output.lines().collect();
            for documented in [
                "and",
                "accept-autosuggestion",
                "backward-char",
                "repaint",
                "self-insert",
            ] {
                assert!(names.contains(&documented), "{documented} in {names:?}");
            }
        }

        /// Verifies: REQ-SHELL-42. Technique: partition. Oracle: specification.
        #[test]
        fn list_modes_names_each_mode_of_either_level_once() {
            let ran = ran(
                "bind -M g3_mode_b x true; bind --preset -M g3_mode_a x true; bind -M g3_mode_a y true; \
                 bind --list-modes | string match 'g3_mode_*'; bind -L -x | string match -q g3_mode_b; \
                 echo $status; \
                 bind -e -a -M g3_mode_a; bind -e -a --preset -M g3_mode_a; bind -e -a -M g3_mode_b",
            );
            assert_eq!(ran.output, "g3_mode_a\ng3_mode_b\n0\n");
        }

        /// Verifies: REQ-SHELL-365, REQ-SHELL-476. Technique: partition. Oracle: specification.
        /// `--help` prints the builtin's page, compiled in from `doc_src`.
        #[test]
        fn help_is_asked_and_succeeds() {
            let ran = ran("bind --help; echo $status");
            assert_eq!(
                ran.output,
                format!("{}0\n", crate::builtins::page("bind").text)
            );
        }
    }

    mod levels {
        use crate::builtins::tests::ran;

        /// Verifies: REQ-SHELL-41. Technique: partition. Oracle: specification.
        #[test]
        fn the_default_mode_is_left_unnamed_and_each_level_is_listed_alone() {
            let ran = ran(
                "bind super-f11 'echo g3_user'; bind --preset super-f11 'echo g3_preset'; \
                 bind -M g3_only ctrl-g 'echo g3_only'; \
                 bind --user super-f11; bind --preset super-f11; bind -M g3_only; \
                 bind -e super-f11; bind -e --preset super-f11; bind -e -a -M g3_only; \
                 bind --user --preset super-f11; echo $status",
            );
            assert_eq!(
                ran.output,
                "bind super-f11 'echo g3_user'\nbind --preset super-f11 'echo g3_preset'\n\
                 bind -M g3_only ctrl-g 'echo g3_only'\n1\n"
            );
        }
    }

    mod raw {
        use crate::builtins::tests::ran;

        /// Verifies: REQ-SHELL-384. Technique: partition. Oracle: specification.
        #[test]
        fn a_raw_escape_before_an_escape_is_listed_as_two_escapes() {
            // `\e\e` reads as alt-escape: listed raw, it is two escapes again.
            let ran =
                ran("bind -M g3_raw \\e\\ea 'echo raw'; bind -M g3_raw; bind -e -a -M g3_raw");
            assert_eq!(ran.output, "bind -M g3_raw \\e\\ea 'echo raw'\n");
            assert_eq!(ran.errors, "");
        }
    }

    mod terminal {
        use crate::builtins::bind::bind;
        use crate::builtins::tests::Shell;
        use crate::io::{IoChain, IoStreams, OutputStream, StringOutputStream};
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-41. Technique: partition. Oracle: specification.
        #[test]
        fn a_file_header_is_highlighted_where_standard_output_is_not_redirected() {
            let mut shell = Shell::new();
            let directory = atomos_aosh_tempfile::new_dir().expect("a directory");
            let path = directory.path().join("g3_header.fish");
            std::fs::write(&path, "bind -M g3_header ctrl-o 'echo headed'\n").expect("a script");
            let path = path.to_str().expect("UTF-8");
            shell.ran(&format!("set -g fish_color_comment red; source {path}"));
            let mut out = OutputStream::String(StringOutputStream::new());
            let mut errors = OutputStream::String(StringOutputStream::new());
            let chain = IoChain::new();
            let mut argv = [L!("bind"), L!("-M"), L!("g3_header")];
            let result = {
                let mut streams = IoStreams::new(&mut out, &mut errors, &chain);
                bind(shell.parser(), &mut streams, &mut argv)
            };
            shell.ran("bind -e -a -M g3_header; set -e fish_color_comment");
            let listed = out.contents().to_string();
            assert!(result.is_ok(), "{listed}");
            assert!(
                listed.contains(&format!("Defined in {path}:")),
                "{listed:?}"
            );
            // The header, a comment, in the comment's colour, red.
            assert!(listed.contains("\x1b[31m# Defined in"), "{listed:?}");
            assert!(
                listed.ends_with("bind -M g3_header ctrl-o 'echo headed'\n"),
                "{listed:?}"
            );
            assert_eq!(errors.contents().to_string(), "");
        }
    }

    mod refusals {
        use super::ran;

        /// Runs each script, which `bind` refuses: with the status given and
        /// the message given as the first line of its errors.
        fn refused(cases: &[(&str, i32, &str)]) {
            for &(script, status, message) in cases {
                let ran = ran(&format!("{script}; echo $status"));
                assert_eq!(ran.output, format!("{status}\n"), "{script}");
                assert_eq!(
                    ran.errors.lines().next(),
                    Some(message),
                    "{script}: {}",
                    ran.errors
                );
            }
        }

        /// Verifies: REQ-SHELL-43. Technique: decision-table. Oracle: specification.
        #[test]
        fn refused_options_and_mode_names_fail_with_status_two_and_say_why() {
            refused(&[
                (
                    "bind -m 'bad bind mode' ctrl-x true",
                    2,
                    "bind: bad bind mode: invalid mode name: a name holds only letters, digits \
                     and underscores",
                ),
                (
                    "bind -M bind-mode ctrl-x true",
                    2,
                    "bind: bind-mode: invalid mode name: a name holds only letters, digits and \
                     underscores",
                ),
                (
                    "bind -k nul 'echo foo'",
                    2,
                    "bind: the -k/--key syntax is no longer supported. See `bind --help` and `bind --key-names`",
                ),
                ("bind --g3-unknown", 2, "bind: --g3-unknown: unknown option"),
                (
                    "bind --all=x",
                    2,
                    "bind: --all=x: option does not take an argument",
                ),
                ("bind -M", 2, "bind: -M: option requires an argument"),
                (
                    "bind --color=sometimes",
                    2,
                    "bind: Invalid value for '--color' option: 'sometimes'. Expected 'always', 'never', or 'auto'",
                ),
            ]);
        }

        /// Verifies: REQ-SHELL-385. Technique: decision-table. Oracle: specification.
        #[test]
        fn refused_keys_fail_with_status_one_and_bind_nothing() {
            refused(&[
                (
                    "bind --user --preset -M g3_refused ctrl-q 'echo preset'",
                    1,
                    "bind: --preset --user: options cannot be used together",
                ),
                (
                    "bind -M g3_refused ctrl-\\b",
                    1,
                    "bind: Cannot add control modifier to control character 'ctrl-h'",
                ),
                (
                    "bind -M g3_refused _\\cx_\\ci_\\ei_\\\\_\\'_ 'echo foo'",
                    1,
                    "bind: cannot parse key '_\\cx_\\t_\\ei_\\\\_'_'",
                ),
                (
                    "bind -e -M g3_refused _\\cx_\\ci_\\ei_\\\\_\\'_",
                    1,
                    "bind: cannot parse key '_\\cx_\\t_\\ei_\\\\_'_'",
                ),
            ]);
            let ran = ran("bind --list-modes | string match g3_refused; echo $status");
            assert_eq!(ran.output, "1\n");
        }
    }
}
