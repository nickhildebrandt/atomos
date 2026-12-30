// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/input/binding.rs`; its reading of keys made
//! functions over any input queue, its names by atomos's rules and its tests
//! named by what they show.
//!
//! Key bindings: the set of them, the special input functions, and the matching of the keys
//! that come against them -- the longest, best match of the bind mode wins.

use std::{
    mem,
    sync::{
        Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU32, Ordering},
    },
};

use atomos_aosh_common::{FilenameRef, Named, assert_sorted_by_name, escape, get_by_sorted_name};

use super::input::{CharEvent, CharInputStyle, ImplicitEvent, InputEventQueuer, KeyEvent};
use crate::{
    env::Environment,
    flog::{FloggableDebug, flog},
    global_safety::RelaxedAtomicBool,
    key::{self, Key, Modifiers, canonicalize_raw_escapes, ctrl},
    prelude::*,
    reader::reader_reset_interrupted,
    threads::assert_is_main_thread,
};

/// How well a key event matches a bound key, worst first.
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd)]
pub(crate) enum KeyMatchQuality {
    /// The key of the standard layout matches once shift is applied.
    BaseLayoutModuloShift,
    /// The key of the standard layout matches.
    BaseLayout,
    /// The key matches once shift is applied.
    ModuloShift,
    /// The key is the bound one.
    Exact,
}

impl FloggableDebug for KeyMatchQuality {}

/// How well `event` matches the bound `key`, if at all.
#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "fish_key_reader passes both by reference; the signature is the one it calls"
)]
pub(crate) fn match_key_event_to_key(event: &KeyEvent, key: &Key) -> Option<KeyMatchQuality> {
    if &event.key == key {
        return Some(KeyMatchQuality::Exact);
    }

    let shifted_evt = apply_shift(event.key, false, event.shifted_codepoint);
    let shifted_key = apply_shift(*key, true, '\0');
    if shifted_evt.is_some() && shifted_evt == shifted_key {
        return Some(KeyMatchQuality::ModuloShift);
    }

    let base_layout_codepoint = event.base_layout_codepoint()?;
    let mut base_layout_key = event.key;
    base_layout_key.codepoint = base_layout_codepoint;
    if base_layout_key == *key {
        return Some(KeyMatchQuality::BaseLayout);
    }
    let shifted_base_layout_key = apply_shift(base_layout_key, true, '\0');
    (shifted_base_layout_key.is_some() && shifted_base_layout_key == shifted_key)
        .then_some(KeyMatchQuality::BaseLayoutModuloShift)
}

/// The key with shift applied: its shifted code point, or for `do_ascii` an ASCII letter's
/// capital; none where shift cannot be applied.
fn apply_shift(mut key: Key, do_ascii: bool, shifted_codepoint: char) -> Option<Key> {
    if !key.modifiers.shift {
        return Some(key);
    }
    if shifted_codepoint != '\0' {
        key.codepoint = shifted_codepoint;
    } else if do_ascii && key.codepoint.is_ascii_lowercase() {
        // For backwards compatibility, we convert the "bind shift-a" notation to "bind A".
        // This enables us to match "A" events which are the legacy encoding for keys that
        // generate text -- until we request kitty's "Report all keys as escape codes".
        // We do not currently convert notation of keys outside ASCII, such as "bind shift-"
        // with a lowercase umlaut.
        key.codepoint = key.codepoint.to_ascii_uppercase();
    } else {
        return None;
    }
    key.modifiers.shift = false;
    Some(key)
}

/// The variable holding the bind mode.
pub(crate) const FISH_BIND_MODE_VAR: &wstr = L!("fish_bind_mode");
/// The bind mode without the variable.
pub(crate) const DEFAULT_BIND_MODE: &wstr = L!("default");

/// A binding's keys and mode, as `bind` lists them.
#[derive(Debug, Clone)]
pub(crate) struct BindingName {
    /// The keys.
    pub(crate) seq: Vec<Key>,
    /// The bind mode.
    pub(crate) mode: WString,
}

/// How a binding's keys were written.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum KeyNameStyle {
    /// As key names.
    Normal,
    /// As the raw escape sequence the terminal sends.
    RawEscapeSequence,
}

/// Struct representing a keybinding.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Binding {
    /// Character sequence which triggers this binding.
    seq: Vec<Key>,
    /// Commands that should be evaluated by this binding.
    pub(crate) commands: Vec<WString>,
    /// We wish to preserve the user-specified order. This is just an incrementing value.
    specification_order: u32,
    /// Mode in which this command should be evaluated.
    pub(crate) mode: WString,
    /// New mode that should be switched to after command evaluation, or None to leave the mode unchanged.
    pub(crate) sets_mode: Option<WString>,
    /// Perhaps this binding was created using a raw escape sequence.
    pub(crate) key_name_style: KeyNameStyle,
    /// The file from which the binding was created, or None if not from a file.
    pub(crate) definition_file: Option<FilenameRef>,
}

impl Binding {
    /// Create a new binding.
    fn new(
        seq: Vec<Key>,
        commands: Vec<WString>,
        mode: WString,
        sets_mode: Option<WString>,
        key_name_style: KeyNameStyle,
        definition_file: Option<FilenameRef>,
    ) -> Binding {
        static LAST_INPUT_MAP_SPEC_ORDER: AtomicU32 = AtomicU32::new(0);
        let specification_order = 1 + LAST_INPUT_MAP_SPEC_ORDER.fetch_add(1, Ordering::Relaxed);
        assert!(
            sets_mode.is_none() || !mode.is_empty(),
            "sets_mode set but mode is empty"
        );
        Binding {
            seq,
            commands,
            specification_order,
            mode,
            sets_mode,
            key_name_style,
            definition_file,
        }
    }

    /// Return true if this is a generic binding, i.e. acts as a fallback.
    fn is_generic(&self) -> bool {
        self.seq.is_empty()
    }
}

/// Input function metadata: its name and its command.
struct InputFunctionMetadata {
    /// The name `bind` takes.
    name: &'static wstr,
    /// The command.
    code: ReadlineCmd,
}

impl Named for InputFunctionMetadata {
    fn name(&self) -> &'static wstr {
        self.name
    }
}

/// Declares the special input functions once: their enumeration, and their names in the same
/// order, which must be sorted.
macro_rules! define_readline_cmds {
    {
        $( ( $name:literal, $readline_cmd:ident ), )*
    } => {
        /// A special input function (a readline command), as `bind --function-names` lists them.
        #[derive(Debug, Clone, Copy, PartialEq)]
        pub(crate) enum ReadlineCmd {
            $( $readline_cmd , )*
        }

        /// A static mapping of all readline commands as strings to their `ReadlineCmd` equivalent.
        const INPUT_FUNCTION_METADATA: &[InputFunctionMetadata] = &[
            $(
                InputFunctionMetadata { name: L!($name), code: ReadlineCmd::$readline_cmd },
            )*
        ];
        assert_sorted_by_name!(INPUT_FUNCTION_METADATA);
    }
}

define_readline_cmds! {
    ("accept-autosuggestion", AcceptAutosuggestion),
    ("and", FuncAnd),
    ("backward-bigword", BackwardBigword),
    ("backward-bigword-end", BackwardBigwordEnd),
    ("backward-char", BackwardChar),
    ("backward-char-passive", BackwardCharPassive),
    ("backward-delete-char", BackwardDeleteChar),
    ("backward-jump", BackwardJump),
    ("backward-jump-till", BackwardJumpTill),
    ("backward-kill-bigword", BackwardKillBigword),
    ("backward-kill-line", BackwardKillLine),
    ("backward-kill-path-component", BackwardKillPathComponent),
    ("backward-kill-token", BackwardKillToken),
    ("backward-kill-word", BackwardKillWord),
    ("backward-path-component", BackwardPathComponent),
    ("backward-token", BackwardToken),
    ("backward-word", BackwardWord),
    ("backward-word-end", BackwardWordEnd),
    ("begin-selection", BeginSelection),
    ("begin-undo-group", BeginUndoGroup),
    ("beginning-of-buffer", BeginningOfBuffer),
    ("beginning-of-history", BeginningOfHistory),
    ("beginning-of-line", BeginningOfLine),
    ("cancel", Cancel),
    ("cancel-commandline", CancelCommandline),
    ("capitalize-word", CapitaliseWord),
    ("clear-commandline", ClearCommandline),
    ("clear-screen", ClearScreenAndRepaint),
    ("complete", Complete),
    ("complete-and-search", CompleteAndSearch),
    ("delete-char", DeleteChar),
    ("delete-or-exit", DeleteOrExit),
    ("down-line", DownLine),
    ("downcase-selection", DowncaseSelection),
    ("downcase-word", DowncaseWord),
    ("end-of-buffer", EndOfBuffer),
    ("end-of-history", EndOfHistory),
    ("end-of-line", EndOfLine),
    ("end-selection", EndSelection),
    ("end-undo-group", EndUndoGroup),
    ("execute", Execute),
    ("exit", Exit),
    ("expand-abbr", ExpandAbbr),
    ("force-repaint", ForceRepaint),
    ("forward-bigword", ForwardBigwordEmacs),
    ("forward-bigword-end", ForwardBigwordEnd),
    ("forward-bigword-vi", ForwardBigwordVi),
    ("forward-char", ForwardChar),
    ("forward-char-passive", ForwardCharPassive),
    ("forward-jump", ForwardJump),
    ("forward-jump-till", ForwardJumpTill),
    ("forward-path-component", ForwardPathComponent),
    ("forward-single-char", ForwardSingleChar),
    ("forward-token", ForwardToken),
    ("forward-word", ForwardWordEmacs),
    ("forward-word-end", ForwardWordEnd),
    ("forward-word-vi", ForwardWordVi),
    ("get-key", GetKey),
    ("history-delete", HistoryDelete),
    ("history-last-token-search-backward", HistoryLastTokenSearchBackward),
    ("history-last-token-search-forward", HistoryLastTokenSearchForward),
    ("history-pager", HistoryPager),
    ("history-pager-delete", HistoryPagerDelete),
    ("history-prefix-search-backward", HistoryPrefixSearchBackward),
    ("history-prefix-search-forward", HistoryPrefixSearchForward),
    ("history-search-backward", HistorySearchBackward),
    ("history-search-forward", HistorySearchForward),
    ("history-token-search-backward", HistoryTokenSearchBackward),
    ("history-token-search-forward", HistoryTokenSearchForward),
    ("insert-line-over", InsertLineOver),
    ("insert-line-under", InsertLineUnder),
    ("jump-till-matching-bracket", JumpTillMatchingBracket),
    ("jump-to-matching-bracket", JumpToMatchingBracket),
    ("kill-a-bigword", KillABigWord),
    ("kill-a-word", KillAWord),
    ("kill-bigword", KillBigwordEmacs),
    ("kill-bigword-vi", KillBigwordVi),
    ("kill-inner-bigword", KillInnerBigWord),
    ("kill-inner-line", KillInnerLine),
    ("kill-inner-word", KillInnerWord),
    ("kill-line", KillLine),
    ("kill-path-component", KillPathComponent),
    ("kill-selection", KillSelection),
    ("kill-token", KillToken),
    ("kill-whole-line", KillWholeLine),
    ("kill-word", KillWordEmacs),
    ("kill-word-vi", KillWordVi),
    ("nextd-or-forward-word", NextdOrForwardWordEmacs),
    ("or", FuncOr),
    ("pager-toggle-search", PagerToggleSearch),
    ("prevd-or-backward-word", PrevdOrBackwardWord),
    ("redo", Redo),
    ("repaint", Repaint),
    ("repaint-mode", RepaintMode),
    ("repeat-jump", RepeatJump),
    ("repeat-jump-reverse", ReverseRepeatJump),
    ("scrollback-push", ScrollbackPush),
    ("self-insert", SelfInsert),
    ("self-insert-notfirst", SelfInsertNotFirst),
    ("suppress-autosuggestion", SuppressAutosuggestion),
    ("swap-selection-start-stop", SwapSelectionStartStop),
    ("togglecase-char", TogglecaseChar),
    ("togglecase-selection", TogglecaseSelection),
    ("transpose-chars", TransposeChars),
    ("transpose-words", TransposeWords),
    ("undo", Undo),
    ("up-line", UpLine),
    ("upcase-selection", UpcaseSelection),
    ("upcase-word", UpcaseWord),
    ("yank", Yank),
    ("yank-pop", YankPop),
}

/// The set of bindings from character sequences to commands.
#[derive(Debug, Default)]
pub(crate) struct BindingSet {
    /// The user's bindings.
    bindings: Vec<Binding>,
    /// The preset bindings.
    preset_bindings: Vec<Binding>,
}

/// Access the singleton binding set.
pub(crate) fn bindings() -> MutexGuard<'static, BindingSet> {
    static BINDINGS: Mutex<BindingSet> = Mutex::new(BindingSet {
        bindings: Vec::new(),
        preset_bindings: Vec::new(),
    });
    BINDINGS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Return the current bind mode.
pub(crate) fn input_get_bind_mode(vars: &dyn Environment) -> WString {
    vars.get(FISH_BIND_MODE_VAR)
        .map_or_else(|| DEFAULT_BIND_MODE.to_owned(), |mode| mode.as_string())
}

/// Returns the arity of a given input function.
fn input_function_arity(function: ReadlineCmd) -> usize {
    match function {
        ReadlineCmd::ForwardJump
        | ReadlineCmd::BackwardJump
        | ReadlineCmd::ForwardJumpTill
        | ReadlineCmd::BackwardJumpTill => 1,
        _ => 0,
    }
}

/// Inserts a binding at the correct position. We sort them in descending order by length, so
/// that we test longer sequences first.
fn binding_insert_sorted(list: &mut Vec<Binding>, new_binding: Binding) {
    let binding_len = new_binding.seq.len();
    let position = list
        .binary_search_by(|binding| binding.seq.len().cmp(&binding_len).reverse())
        .unwrap_or_else(std::convert::identity);
    list.insert(position, new_binding);
}

impl BindingSet {
    /// The user's list, or the preset one.
    fn list_mut(&mut self, user: bool) -> &mut Vec<Binding> {
        if user {
            &mut self.bindings
        } else {
            &mut self.preset_bindings
        }
    }

    /// The user's list, or the preset one.
    fn list(&self, user: bool) -> &[Binding] {
        if user {
            &self.bindings
        } else {
            &self.preset_bindings
        }
    }

    /// Adds a binding, or replaces the commands of the one of its keys and mode.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is a part of the binding as the bind builtin reads it"
    )]
    pub(crate) fn add(
        &mut self,
        sequence: Vec<Key>,
        key_name_style: KeyNameStyle,
        commands: Vec<WString>,
        mode: WString,
        sets_mode: Option<WString>,
        user: bool,
        definition_file: Option<FilenameRef>,
    ) {
        // Update any existing binding with this sequence.
        // FIXME: this makes adding multiple bindings quadratic.
        let list = self.list_mut(user);
        if let Some(binding) = list
            .iter_mut()
            .find(|binding| binding.seq == sequence && binding.mode == mode)
        {
            binding.commands = commands;
            binding.sets_mode = sets_mode;
            binding.definition_file = definition_file;
            return;
        }

        // Add a new binding, using the next order.
        let new_binding = Binding::new(
            sequence,
            commands,
            mode,
            sets_mode,
            key_name_style,
            definition_file,
        );
        binding_insert_sorted(list, new_binding);
    }

    /// Adds a preset binding of one command, which sets the default mode.
    fn add_preset(&mut self, sequence: Vec<Key>, key_name_style: KeyNameStyle, command: &str) {
        self.add(
            sequence,
            key_name_style,
            vec![command.into()],
            DEFAULT_BIND_MODE.to_owned(),
            Some(DEFAULT_BIND_MODE.to_owned()),
            false,
            None,
        );
    }

    /// Returns all binding names and modes.
    pub(crate) fn get_names(&self, user: bool) -> Vec<BindingName> {
        // Sort the bindings by the user specification order, so we can return them in the same order
        // that the user specified them in.
        let mut local_list = self.list(user).to_vec();
        local_list.sort_unstable_by_key(|binding| binding.specification_order);
        local_list
            .into_iter()
            .map(|binding| BindingName {
                seq: binding.seq,
                mode: binding.mode,
            })
            .collect()
    }

    /// Erase all bindings, or those of `mode`.
    pub(crate) fn clear(&mut self, mode: Option<&wstr>, user: bool) {
        self.list_mut(user)
            .retain(|binding| mode.is_some_and(|mode| mode != binding.mode));
    }

    /// Erase binding for specified key sequence; whether there was one.
    pub(crate) fn erase(&mut self, sequence: &[Key], mode: &wstr, user: bool) -> bool {
        let list = self.list_mut(user);
        let Some(position) = list
            .iter()
            .position(|binding| binding.seq == sequence && binding.mode == mode)
        else {
            return false;
        };
        list.remove(position);
        true
    }

    /// Returns the command bound to the specified bind mode.
    ///
    /// If `bind_mode` is None, then binds from all modes are returned.
    pub(crate) fn get<'a>(
        &'a self,
        sequence: &[Key],
        bind_mode: Option<&wstr>,
        user: bool,
    ) -> Vec<&'a Binding> {
        let mut found: Vec<&Binding> = self
            .list(user)
            .iter()
            .filter(|binding| binding.seq == sequence)
            .filter(|binding| bind_mode.is_none_or(|mode| binding.mode == mode))
            .collect();
        if bind_mode.is_some() {
            assert!(found.len() <= 1, "one binding of keys and mode at the most");
        } else {
            found.sort_unstable_by_key(|binding| binding.specification_order);
        }
        found
    }
}

/// Set up arrays used by readch to detect escape sequences for special keys and perform related
/// initializations for our input subsystem.
pub(crate) fn init_input() {
    static DONE: RelaxedAtomicBool = RelaxedAtomicBool::new(false);
    assert_is_main_thread();
    if DONE.swap(true) {
        return;
    }

    add_presets_if_none(&mut bindings());
}

/// Adds the presets to `bindings` if it has none.
fn add_presets_if_none(bindings: &mut BindingSet) {
    // If we have no keybindings, add a few simple defaults.
    if bindings.preset_bindings.is_empty() {
        add_presets(bindings);
    }
}

/// The preset bindings: a few simple defaults.
fn add_presets(bindings: &mut BindingSet) {
    let mut add = |key: Vec<Key>, command: &str| {
        bindings.add_preset(key, KeyNameStyle::Normal, command);
    };
    add(vec![], "self-insert");
    add(vec![Key::from_raw(key::ENTER)], "execute");
    add(vec![Key::from_raw(key::TAB)], "complete");
    add(vec![ctrl('c')], "cancel-commandline");
    add(vec![ctrl('d')], "exit");
    add(vec![ctrl('e')], "bind");
    add(vec![ctrl('s')], "pager-toggle-search");
    add(vec![ctrl('u')], "backward-kill-line");
    add(vec![Key::from_raw(key::BACKSPACE)], "backward-delete-char");
    // Arrows - can't have functions, so *-or-search isn't available.
    add(vec![Key::from_raw(key::UP)], "up-line");
    add(vec![Key::from_raw(key::DOWN)], "down-line");
    add(vec![Key::from_raw(key::RIGHT)], "forward-char");
    add(vec![Key::from_raw(key::LEFT)], "backward-char");
    // Emacs style
    add(vec![ctrl('p')], "up-line");
    add(vec![ctrl('n')], "down-line");
    add(vec![ctrl('b')], "backward-char");
    add(vec![ctrl('f')], "forward-char");

    for (escape_sequence, command) in [
        ("\x1B[A", "up-line"),
        ("\x1B[B", "down-line"),
        ("\x1B[C", "forward-char"),
        ("\x1B[D", "backward-char"),
    ] {
        bindings.add_preset(
            canonicalize_raw_escapes(escape_sequence.chars().map(Key::from_raw).collect()),
            KeyNameStyle::RawEscapeSequence,
            command,
        );
    }
}

/// A struct which allows accumulating input events, or returns them to the queue.
/// This contains a list of events which have been dequeued, and a current index into that list.
struct EventQueuePeeker<'q, Queuer: InputEventQueuer + ?Sized> {
    /// The list of events which have been dequeued.
    peeked: Vec<CharEvent>,

    /// If set, then some previous timed event timed out.
    had_timeout: bool,

    /// The current index. This never exceeds `peeked.len()`.
    index: usize,
    /// The current index within the raw characters within a single key event.
    subindex: usize,

    /// The queue from which to read more events.
    event_queue: &'q mut Queuer,
}

/// A binding that matched, how well, and where the peeker stood after it.
struct MatchedBinding<'a> {
    /// The binding.
    binding: &'a Binding,
    /// How well each of its keys matched.
    quality: Vec<KeyMatchQuality>,
    /// The peeker's index after it.
    index: usize,
    /// The peeker's subindex after it.
    subindex: usize,
}

impl<'q, Queuer: InputEventQueuer + ?Sized> EventQueuePeeker<'q, Queuer> {
    /// The peeker of `event_queue`, nothing peeked yet.
    fn new(event_queue: &'q mut Queuer) -> Self {
        EventQueuePeeker {
            peeked: Vec::new(),
            had_timeout: false,
            index: 0,
            subindex: 0,
            event_queue,
        }
    }

    /// Return the next event.
    fn next_event(&mut self) -> CharEvent {
        assert_eq!(self.subindex, 0, "the next event begins at a whole event");
        if self.index == self.peeked.len() {
            let event = self.event_queue.readch();
            self.peeked.push(event);
        }
        let event = self.peeked[self.index].clone();
        self.index += 1;
        event
    }

    /// Reads the next event, within the escape delay where `escaped`, else the sequence key
    /// delay; none on a timeout, which is remembered.
    fn read_timed(&mut self, escaped: bool) -> Option<CharEvent> {
        let event = if escaped {
            flog!(reader, "reading timed escape");
            self.event_queue.readch_timed_esc()
        } else {
            flog!(reader, "readch timed sequence key");
            self.event_queue.readch_timed_sequence_key()
        };
        self.had_timeout |= event.is_none();
        event
    }

    /// Moves past the key event `length` raw characters long by `step` characters.
    fn advance_within(&mut self, step: usize, length: usize) {
        self.subindex += step;
        if self.subindex == length {
            self.index += 1;
            self.subindex = 0;
        }
    }

    /// Check if the next event is the given character. This advances the index on success only.
    /// If `escaped` is set, then return false if this (or any other) character had a timeout.
    fn next_is_char(
        &mut self,
        style: &KeyNameStyle,
        key: Key,
        escaped: bool,
    ) -> Option<KeyMatchQuality> {
        // See if we had a timeout already.
        if escaped && self.had_timeout {
            return None;
        }
        // Grab a new event if we have exhausted what we have already peeked.
        // Use either readch or readch_timed, per our param.
        if self.index == self.peeked.len() {
            let new_event = self.read_timed(escaped)?;
            flog!(reader, format!("adding peeked {:?}", new_event));
            self.peeked.push(new_event);
        }
        // Now we have peeked far enough; check the event.
        // If it matches the char, then increment the index.
        let key_event = self.peeked[self.index].get_key()?.clone();
        if key_event.seq == L!("\x1b") && key.modifiers == Modifiers::ALT {
            self.index += 1;
            self.subindex = 0;
            flog!(reader, "matched delayed escape prefix in alt sequence");
            return self.next_is_char(style, Key::from_raw(key.codepoint), true);
        }
        if *style == KeyNameStyle::Normal {
            let result = match_key_event_to_key(&key_event.key, &key);
            if let Some(key_match) = &result {
                self.index += 1;
                flog!(reader, "matched full key", key, "kind", key_match);
            }
            return result;
        }
        let actual_seq = key_event.seq.as_char_slice();
        let seq_char = *actual_seq.get(self.subindex)?;
        if Key::from_single_char(seq_char) == key {
            self.advance_within(1, actual_seq.len());
            flog!(
                reader,
                format!(
                    "matched char {} with offset {} within raw sequence of length {}",
                    key,
                    self.subindex,
                    actual_seq.len()
                )
            );
            return Some(KeyMatchQuality::Exact);
        }
        if key.modifiers != Modifiers::ALT || seq_char != '\x1b' {
            return None;
        }
        if self.subindex + 1 == actual_seq.len() {
            self.index += 1;
            self.subindex = 0;
            flog!(reader, "matched escape prefix in raw escape sequence");
            return self.next_is_char(style, Key::from_raw(key.codepoint), true);
        }
        let next = Key::from_single_char(actual_seq[self.subindex + 1]);
        if next.codepoint != key.codepoint {
            return None;
        }
        self.advance_within(2, actual_seq.len());
        flog!(reader, format!("matched {key} against raw escape sequence"));
        Some(KeyMatchQuality::Exact)
    }

    /// Consume all events up to the current index.
    /// Remaining events are returned to the queue.
    fn consume(mut self) -> Vec<CharEvent> {
        // Note this deliberately takes 'self' by value.
        self.event_queue
            .insert_front(self.peeked.drain(self.index..));
        self.index = 0;
        self.subindex = 0;
        mem::take(&mut self.peeked)
    }

    /// Test if any of our peeked events are readline or `check_exit`.
    fn char_sequence_interrupted(&self) -> bool {
        self.peeked.iter().any(|event| {
            event.is_readline_or_command()
                || matches!(event, CharEvent::Implicit(ImplicitEvent::CheckExit))
        })
    }

    /// Reset our index back to 0.
    fn restart(&mut self) {
        self.index = 0;
        self.subindex = 0;
    }

    /// Return true if this `peeker` matches a given sequence of char events given by `str`.
    fn try_peek_sequence(
        &mut self,
        style: &KeyNameStyle,
        seq: &[Key],
        quality: &mut Vec<KeyMatchQuality>,
    ) -> bool {
        let mut previous = None;
        for key in seq {
            // If we just read an escape, we need to add a timeout for the next char,
            // to distinguish between the actual escape key and an "alt"-modifier.
            let escaped =
                *style != KeyNameStyle::Normal && previous == Some(Key::from_raw(key::ESCAPE));
            let Some(key_match) = self.next_is_char(style, *key, escaped) else {
                return false;
            };
            quality.push(key_match);
            previous = Some(*key);
        }
        if self.subindex != 0 {
            flog!(
                reader,
                "legacy binding matched prefix of key encoding but did not consume all of it"
            );
            return false;
        }
        true
    }

    /// Return the first binding that matches from the given binding set, walking first over the
    /// user's binding list, then the preset list.
    /// Return none if nothing matches, or if we may have matched a longer sequence but it was
    /// interrupted by a readline event.
    fn find_binding(&mut self, set: &BindingSet) -> Option<Binding> {
        let bind_mode = self.event_queue.get_bind_mode();
        let mut deferred: Option<MatchedBinding<'_>> = None;
        let mut quality = vec![];
        let of_mode = set
            .bindings
            .iter()
            .chain(set.preset_bindings.iter())
            .filter(|binding| binding.mode == bind_mode);
        for binding in of_mode {
            // Defer generic bindings until the end.
            if binding.is_generic() {
                if deferred.is_none() {
                    deferred = Some(MatchedBinding {
                        binding,
                        quality: vec![],
                        index: self.index,
                        subindex: self.subindex,
                    });
                }
                continue;
            }

            if self.try_peek_sequence(&binding.key_name_style, &binding.seq, &mut quality) {
                // A binding for just escape should also be deferred
                // so escape sequences take precedence.
                let is_escape = binding.seq == [Key::from_raw(key::ESCAPE)];
                let is_perfect_match = quality
                    .iter()
                    .all(|key_match| *key_match == KeyMatchQuality::Exact);
                if !is_escape && is_perfect_match {
                    return Some(binding.clone());
                }
                if deferred
                    .as_ref()
                    .is_none_or(|matched| !is_escape && quality >= matched.quality)
                {
                    deferred = Some(MatchedBinding {
                        binding,
                        quality: mem::take(&mut quality),
                        index: self.index,
                        subindex: self.subindex,
                    });
                }
            }
            quality.clear();
            self.restart();
        }
        if self.char_sequence_interrupted() {
            // We might have matched a longer sequence, but we were interrupted, e.g. by a signal.
            flog!(reader, "torn sequence, rearranging events");
            return None;
        }

        deferred.map(|matched| {
            self.index = matched.index;
            self.subindex = matched.subindex;
            matched.binding.clone()
        })
    }
}

impl<Queue: InputEventQueuer + ?Sized> Drop for EventQueuePeeker<'_, Queue> {
    fn drop(&mut self) {
        assert!(
            self.index == 0 && self.subindex == 0,
            "Events left on the queue - missing restart or consume?",
        );
        self.event_queue.insert_front(self.peeked.drain(..));
    }
}

/// Read a key from `queue`, the bindings applied: an event with no binding to run is returned,
/// a bound key's commands are queued and read in turn.
pub(super) fn read_char<Queue: InputEventQueuer + ?Sized>(queue: &mut Queue) -> CharEvent {
    // Clear the interrupted flag.
    reader_reset_interrupted();

    // Search for sequence in binding tables.
    loop {
        let event = queue.readch();
        match event {
            CharEvent::Readline(mut readline_event) => match readline_event.cmd {
                ReadlineCmd::SelfInsert | ReadlineCmd::SelfInsertNotFirst | ReadlineCmd::GetKey => {
                    return self_insert(
                        queue,
                        readline_event.cmd,
                        mem::take(&mut readline_event.key_events),
                    );
                }
                ReadlineCmd::FuncAnd | ReadlineCmd::FuncOr => {
                    // If previous function has bad status, skip all functions that follow us.
                    if queue.function_status() != (readline_event.cmd == ReadlineCmd::FuncAnd) {
                        queue.drop_leading_readline_events();
                    }
                }
                _ => return CharEvent::Readline(readline_event),
            },
            CharEvent::Key(ref key_event) => {
                flog!(
                    reader,
                    "Read char",
                    key_event.key,
                    format!(
                        "-- {:?} -- {:?}",
                        key_event.key,
                        key_event.seq.chars().map(u32::from).collect::<Vec<_>>()
                    )
                );
                queue.push_front(event);
                binding_execute_matching_or_generic(queue);
            }
            CharEvent::Command(_) | CharEvent::Implicit(_) | CharEvent::QueryResult(_) => {
                return event;
            }
        }
    }
}

/// The key a self-insert (`cmd`) inserts: its triggering `key_events` first, else the next key
/// read; `self-insert-notfirst` marks it, `get-key` turns it into a command setting `fish_key`.
fn self_insert<Queue: InputEventQueuer + ?Sized>(
    queue: &mut Queue,
    cmd: ReadlineCmd,
    key_events: Vec<CharEvent>,
) -> CharEvent {
    // Typically self-insert is generated by the generic (empty) binding.
    // However if it is generated by a real sequence, then insert that sequence.
    queue.insert_front(key_events);
    // fish-shell issue 1595: ensure we only insert characters, not readline functions. The
    // common case is that this will be empty.
    let mut result = read_character_matching(queue, |event| {
        matches!(
            event,
            CharEvent::Key(_) | CharEvent::Implicit(ImplicitEvent::Eof)
        )
    });

    // Hackish: mark the input style.
    match (&mut result, cmd) {
        (CharEvent::Key(key_event), ReadlineCmd::SelfInsertNotFirst) => {
            key_event.input_style = CharInputStyle::NotFirst;
        }
        (CharEvent::Key(key_event), ReadlineCmd::GetKey) => {
            let text = key_event
                .key
                .text_to_insert()
                .map_or_else(WString::new, WString::from_iter);
            return CharEvent::Command(sprintf!("set -g fish_key %s", escape(&text)));
        }
        _ => (),
    }
    result
}

/// Runs the binding the next keys match, or drops the key no binding matches; a sequence
/// interrupted by other events is put back behind them.
fn binding_execute_matching_or_generic<Queue: InputEventQueuer + ?Sized>(queue: &mut Queue) {
    let mut peeker = EventQueuePeeker::new(queue);
    // Check for ordinary bindings.
    let bindings = bindings();
    let found = peeker.find_binding(&bindings);
    drop(bindings);
    if let Some(binding) = found {
        flog!(
            reader,
            format!("Found binding {:?} from {:?}", &binding, &peeker.peeked)
        );
        let key_events = peeker.consume();
        binding_execute(queue, &binding, &key_events);
        return;
    }

    if peeker.char_sequence_interrupted() {
        // This may happen if we received a signal in the middle of an escape sequence or other
        // multi-char binding. Move these non-char events to the front of the queue, handle them
        // first, and then later we'll return and try the sequence again. See fish-shell
        // issue 8628.
        peeker.consume();
        queue.promote_interruptions_to_front();
        return;
    }

    flog!(reader, "no generic found, ignoring char...");
    peeker.next_event();
    peeker.consume();
}

/// Pick through the queue of incoming characters until we get to one that matches.
fn read_character_matching<Queue: InputEventQueuer + ?Sized>(
    queue: &mut Queue,
    predicate: impl Fn(&CharEvent) -> bool,
) -> CharEvent {
    let mut saved_events = mem::take(&mut queue.get_input_data_mut().event_storage);
    assert!(saved_events.is_empty(), "event_storage should be empty");

    let event_to_return = loop {
        let event = queue.readch();
        if predicate(&event) {
            break event;
        }
        saved_events.push(event);
    };

    // Restore any readline functions
    queue.insert_front(saved_events.drain(..));
    queue.get_input_data_mut().event_storage = saved_events;
    event_to_return
}

/// Perform the action of the specified binding.
fn binding_execute<Queue: InputEventQueuer + ?Sized>(
    queue: &mut Queue,
    binding: &Binding,
    key_events: &[CharEvent],
) {
    let has_command = binding
        .commands
        .iter()
        .any(|command| input_function_get_code(command).is_none());
    if has_command {
        queue.push_front(CharEvent::from_check_exit());
    }
    for command in binding.commands.iter().rev() {
        let event = match input_function_get_code(command) {
            Some(code) => {
                function_push_args(queue, code);
                CharEvent::from_readline(code, key_events.to_vec())
            }
            None => CharEvent::Command(command.clone()),
        };
        queue.push_front(event);
    }
    // Missing bind mode indicates to not reset the mode (fish-shell issue 2871)
    if let Some(mode) = binding.sets_mode.as_ref() {
        queue.push_front(CharEvent::Command(sprintf!(
            "set --global %s %s",
            FISH_BIND_MODE_VAR,
            escape(mode)
        )));
    }
}

/// Reads the arguments of the input function `code`: the first character of each next key,
/// the events before it put back.
fn function_push_args<Queue: InputEventQueuer + ?Sized>(queue: &mut Queue, code: ReadlineCmd) {
    let arity = input_function_arity(code);
    let mut skipped = mem::take(&mut queue.get_input_data_mut().event_storage);
    assert!(skipped.is_empty(), "event_storage should be empty");

    for _ in 0..arity {
        // Skip and queue up any function codes. See fish-shell issue 2357.
        let argument = loop {
            let event = queue.readch();
            // TODO forward the whole key
            let text = event
                .get_key()
                .and_then(|key_event| key_event.key.text_to_insert())
                .and_then(|mut text| text.next());
            if let Some(character) = text {
                break character;
            }
            skipped.push(event);
        };
        queue
            .get_input_data_mut()
            .input_function_args
            .push(argument);
    }

    // Push the function codes back into the input stream.
    queue.insert_front(skipped.drain(..));
    queue.get_input_data_mut().event_storage = skipped;
}

/// Returns a list of all existing input function names.
pub(crate) fn input_function_get_names() -> Vec<&'static wstr> {
    // Note: the C++ cached this, but we don't to save memory.
    INPUT_FUNCTION_METADATA
        .iter()
        .map(|metadata| metadata.name)
        .collect()
}

/// The input function of `name`.
pub(crate) fn input_function_get_code(name: &wstr) -> Option<ReadlineCmd> {
    // `input_function_metadata` is required to be kept in asciibetical order, making it OK to do
    // a binary search for the matching name.
    get_by_sorted_name(name, INPUT_FUNCTION_METADATA).map(|metadata| metadata.code)
}

#[cfg(test)]
mod tests {
    use super::{
        BindingSet, DEFAULT_BIND_MODE, EventQueuePeeker, KeyMatchQuality, KeyNameStyle,
        ReadlineCmd, add_presets_if_none, bindings, init_input, input_function_get_code,
        input_function_get_names, input_get_bind_mode, match_key_event_to_key,
        read_character_matching, self_insert,
    };
    use crate::{
        env::EnvNull,
        input::{
            CharEvent, CharInputStyle, ImplicitEvent, InputEventQueuer as _,
            InputEventQueuerExt as _, KeyEvent, input::tests::PipeQueue,
        },
        key::{self, Key, Modifiers, alt, canonicalize_raw_escapes, ctrl},
        prelude::{L, WString, wstr},
        tests::prelude::{serial, test_init},
    };

    /// The bind mode the tests' bindings are in, apart from everyone else's.
    const MODE: &wstr = L!("aoshm6-test-mode");

    /// The keys of `text`, each a raw key.
    fn keys(text: &str) -> Vec<Key> {
        text.chars().map(Key::from_raw).collect()
    }

    /// Binds `seq` to `commands` in the tests' mode, for the user, in the global set.
    fn bind(seq: Vec<Key>, style: KeyNameStyle, commands: &[&str], sets_mode: Option<&wstr>) {
        bindings().add(
            seq,
            style,
            commands.iter().map(|&command| command.into()).collect(),
            MODE.to_owned(),
            sets_mode.map(ToOwned::to_owned),
            true,
            None,
        );
    }

    /// A queue in the tests' mode holding `events`, its pipe closed.
    fn queue_of(events: Vec<CharEvent>) -> PipeQueue {
        let mut queue = PipeQueue::reading(b"");
        queue.pipe.close();
        queue.bind_mode = MODE.to_owned();
        for event in events {
            queue.push_back(event);
        }
        queue
    }

    /// The events `read_char` gives until the end, the tests' bindings cleared afterwards.
    fn read_all(events: Vec<CharEvent>) -> Vec<CharEvent> {
        let mut queue = queue_of(events);
        let read = std::iter::from_fn(|| match queue.read_char() {
            CharEvent::Implicit(ImplicitEvent::Eof) => None,
            event => Some(event),
        })
        .collect();
        bindings().clear(Some(MODE), true);
        read
    }

    /// The key event of a code point.
    fn char_event(character: char) -> CharEvent {
        CharEvent::from_char(character)
    }

    mod matching {
        use super::{
            BindingSet, EventQueuePeeker, Key, KeyEvent, KeyMatchQuality, KeyNameStyle, MODE,
            Modifiers, WString, char_event, keys, match_key_event_to_key, queue_of,
        };

        /// The modifier sets the matching tables use.
        fn modifiers() -> [Modifiers; 4] {
            let ctrl_shift = Modifiers {
                ctrl: true,
                shift: true,
                ..Modifiers::default()
            };
            [
                Modifiers::default(),
                Modifiers::SHIFT,
                Modifiers::CTRL,
                ctrl_shift,
            ]
        }

        /// Checks each event of `table` against its key.
        fn check_matches(table: &[(KeyEvent, Key, Option<KeyMatchQuality>)]) {
            for (event, key, quality) in table {
                assert_eq!(
                    match_key_event_to_key(event, key),
                    *quality,
                    "{event:?} {key:?}"
                );
            }
        }

        /// Verifies: REQ-SHELL-125. Technique: decision-table. Oracle: specification.
        #[test]
        fn a_key_event_matches_a_bound_key_exactly_or_modulo_shift() {
            let [none, shift, ctrl, ctrl_shift] = modifiers();
            let exact = Some(KeyMatchQuality::Exact);
            let modulo_shift = Some(KeyMatchQuality::ModuloShift);
            let text = ['\0'; 4];
            // A with umlaut, lower and upper case.
            let (a_umlaut, a_umlaut_upper) = ('\u{e4}', '\u{c4}');
            let ctrl_shift_equals =
                KeyEvent::new_with(ctrl_shift, true, '=', Some('+'), None, text);
            let caps_ctrl_shift_umlaut = KeyEvent::new(ctrl_shift, a_umlaut);
            let caps_ctrl_shift_umlaut_shifted =
                KeyEvent::new_with(ctrl_shift, true, a_umlaut, Some(a_umlaut_upper), None, text);
            check_matches(&[
                (KeyEvent::new(none, 'a'), Key::new(none, 'a'), exact),
                (KeyEvent::new(none, 'a'), Key::new(none, 'A'), None),
                (KeyEvent::new(shift, 'a'), Key::new(shift, 'a'), exact),
                (KeyEvent::new(shift, 'a'), Key::new(none, 'A'), None),
                (
                    KeyEvent::new(shift, a_umlaut),
                    Key::new(none, a_umlaut_upper),
                    None,
                ),
                // For historical reasons we canonicalize notation for ASCII keys like
                // "shift-a" to "A", but not "shift-a" events - those should send a shifted key.
                (KeyEvent::new(none, 'A'), Key::new(shift, 'a'), modulo_shift),
                (KeyEvent::new(none, 'A'), Key::new(shift, 'A'), None),
                (
                    KeyEvent::new(none, a_umlaut_upper),
                    Key::new(none, a_umlaut_upper),
                    exact,
                ),
                (
                    KeyEvent::new(none, a_umlaut_upper),
                    Key::new(shift, a_umlaut),
                    None,
                ),
                // For code points that are not letters with uppercase/lowercase versions, we
                // use the shifted key in the canonical notation, because the unshifted one may
                // depend on the keyboard layout.
                (ctrl_shift_equals, Key::new(ctrl_shift, '='), exact),
                (ctrl_shift_equals, Key::new(ctrl, '+'), modulo_shift),
                (ctrl_shift_equals, Key::new(ctrl_shift, '+'), None),
                (ctrl_shift_equals, Key::new(ctrl, '='), None),
                // Without a shifted codepoint, we cannot easily match ctrl-A-umlaut.
                (
                    caps_ctrl_shift_umlaut,
                    Key::new(ctrl_shift, a_umlaut),
                    exact,
                ),
                (caps_ctrl_shift_umlaut, Key::new(ctrl, a_umlaut), None),
                (caps_ctrl_shift_umlaut, Key::new(ctrl, a_umlaut_upper), None),
                (
                    caps_ctrl_shift_umlaut,
                    Key::new(ctrl_shift, a_umlaut_upper),
                    None,
                ),
                // With a shifted codepoint, we can match the alternative notation too.
                (
                    caps_ctrl_shift_umlaut_shifted,
                    Key::new(ctrl_shift, a_umlaut),
                    exact,
                ),
                (
                    caps_ctrl_shift_umlaut_shifted,
                    Key::new(ctrl, a_umlaut),
                    None,
                ),
                (
                    caps_ctrl_shift_umlaut_shifted,
                    Key::new(ctrl, a_umlaut_upper),
                    modulo_shift,
                ),
                (
                    caps_ctrl_shift_umlaut_shifted,
                    Key::new(ctrl_shift, a_umlaut_upper),
                    None,
                ),
            ]);
        }

        /// Verifies: REQ-SHELL-125. Technique: decision-table. Oracle: specification.
        #[test]
        fn a_key_event_matches_a_bound_key_by_its_base_layout() {
            let [none, _, ctrl, ctrl_shift] = modifiers();
            let text = ['\0'; 4];
            // The Cyrillic tse, lower and upper case.
            let (tse, tse_upper) = ('\u{446}', '\u{426}');
            let ctrl_tse = KeyEvent::new_with(ctrl, true, tse, None, Some('w'), text);
            let ctrl_shift_tse =
                KeyEvent::new_with(ctrl_shift, true, tse, Some(tse_upper), Some('w'), text);
            let dvorak_s = KeyEvent::new_with(none, false, 's', None, Some(';'), text);
            let exact = Some(KeyMatchQuality::Exact);
            let base_layout = Some(KeyMatchQuality::BaseLayout);
            check_matches(&[
                (ctrl_tse, Key::new(ctrl, tse), exact),
                (ctrl_tse, Key::new(ctrl, 'w'), base_layout),
                (ctrl_tse, Key::new(ctrl_shift, tse), None),
                (ctrl_tse, Key::new(ctrl_shift, 'w'), None),
                (
                    ctrl_shift_tse,
                    Key::new(ctrl, 'W'),
                    Some(KeyMatchQuality::BaseLayoutModuloShift),
                ),
                (ctrl_shift_tse, Key::new(ctrl, 'w'), None),
                // "bind ctrl-TSE" wins over "bind ctrl-shift-w": shift transformation is
                // less magic than base-key transformation.
                (
                    ctrl_shift_tse,
                    Key::new(ctrl, tse_upper),
                    Some(KeyMatchQuality::ModuloShift),
                ),
                (ctrl_shift_tse, Key::new(ctrl_shift, 'w'), base_layout),
                (dvorak_s, Key::new(none, 's'), exact),
                (dvorak_s, Key::new(none, ';'), None),
            ]);
        }

        /// Verifies: REQ-SHELL-125. Technique: state-transition. Oracle: specification.
        #[test]
        fn the_longest_binding_wins_over_its_prefix_whatever_the_order() {
            let prefix = keys("qqqqqqqa");
            let mut desired = prefix.clone();
            desired.push(Key::from_raw('a'));
            let mut set = BindingSet::default();
            for (seq, command) in [(prefix, "up-line"), (desired.clone(), "down-line")] {
                set.add(
                    seq,
                    KeyNameStyle::Normal,
                    vec![command.into()],
                    MODE.to_owned(),
                    None,
                    true,
                    None,
                );
            }
            let mut queue = queue_of(
                desired
                    .iter()
                    .map(|key| char_event(key.codepoint))
                    .collect(),
            );
            let mut peeker = EventQueuePeeker::new(&mut queue);
            let binding = peeker.find_binding(&set).map(|binding| binding.commands);
            peeker.restart();
            drop(peeker);
            assert_eq!(binding, Some(vec![WString::from("down-line")]));
            assert_eq!(
                queue.queued().len(),
                desired.len(),
                "the peeked keys are put back"
            );
        }
    }

    mod sets {
        use super::{
            BindingSet, DEFAULT_BIND_MODE, EnvNull, Key, KeyNameStyle, L, ReadlineCmd, WString,
            add_presets_if_none, ctrl, init_input, input_function_get_code,
            input_function_get_names, input_get_bind_mode, key, keys, serial, test_init,
        };

        /// Verifies: REQ-SHELL-125. Technique: state-transition. Oracle: specification.
        #[test]
        fn bindings_are_added_replaced_listed_erased_and_cleared() {
            let mut set = BindingSet::default();
            let add = |set: &mut BindingSet, seq: &str, command: &str, mode: &str, user| {
                set.add(
                    keys(seq),
                    KeyNameStyle::Normal,
                    vec![command.into()],
                    mode.into(),
                    None,
                    user,
                    None,
                );
            };
            add(&mut set, "b", "one", "first", true);
            add(&mut set, "a", "two", "first", true);
            add(&mut set, "a", "three", "second", true);
            add(&mut set, "a", "four", "first", true);
            add(&mut set, "c", "preset", "first", false);
            let names: Vec<(Vec<Key>, WString)> = set
                .get_names(true)
                .into_iter()
                .map(|name| (name.seq, name.mode))
                .collect();
            assert_eq!(
                names,
                [
                    (keys("b"), WString::from("first")),
                    (keys("a"), WString::from("first")),
                    (keys("a"), WString::from("second")),
                ],
                "in the order given, a replaced binding in its first place"
            );
            let commands = |found: Vec<&super::super::Binding>| -> Vec<WString> {
                found
                    .into_iter()
                    .flat_map(|binding| binding.commands.clone())
                    .collect()
            };
            assert_eq!(
                commands(set.get(&keys("a"), Some(L!("first")), true)),
                ["four"]
            );
            assert_eq!(commands(set.get(&keys("a"), None, true)), ["four", "three"]);
            assert_eq!(commands(set.get(&keys("c"), None, false)), ["preset"]);

            assert!(set.erase(&keys("a"), L!("second"), true));
            assert!(!set.erase(&keys("a"), L!("second"), true));
            set.clear(Some(L!("first")), true);
            assert!(set.get_names(true).is_empty());
            set.clear(None, false);
            assert!(set.get_names(false).is_empty());
        }

        /// Verifies: REQ-SHELL-127. Technique: partition. Oracle: specification.
        #[test]
        fn the_presets_bind_the_basic_keys_in_the_default_mode() {
            let mut set = BindingSet::default();
            add_presets_if_none(&mut set);
            add_presets_if_none(&mut set);
            let command = |seq: &[Key]| {
                set.get(seq, Some(DEFAULT_BIND_MODE), false)
                    .first()
                    .map(|binding| binding.commands.clone())
            };
            assert_eq!(command(&[]), Some(vec![WString::from("self-insert")]));
            assert_eq!(
                command(&[Key::from_raw(key::ENTER)]),
                Some(vec![WString::from("execute")])
            );
            assert_eq!(command(&[ctrl('d')]), Some(vec![WString::from("exit")]));
            assert_eq!(
                command(&[Key::from_raw(key::UP)]),
                Some(vec![WString::from("up-line")])
            );
            assert_eq!(set.get_names(false).len(), 21);
            assert!(set.get_names(true).is_empty());

            let _serial = serial();
            test_init();
            init_input();
            init_input();
            assert_eq!(input_get_bind_mode(&EnvNull::new()), DEFAULT_BIND_MODE);
        }

        /// Verifies: REQ-SHELL-127. Technique: partition. Oracle: specification.
        #[test]
        fn input_functions_are_found_by_their_names() {
            assert_eq!(
                input_function_get_code(L!("forward-jump")),
                Some(ReadlineCmd::ForwardJump)
            );
            assert_eq!(input_function_get_code(L!("echo")), None);
            let names = input_function_get_names();
            assert!(
                names.is_sorted(),
                "sorted, so that a name is found by halves"
            );
            assert!(names.contains(&L!("self-insert")));
        }
    }

    mod reading {
        use super::{
            CharEvent, CharInputStyle, ImplicitEvent, Key, KeyEvent, KeyNameStyle, L, MODE,
            Modifiers, PipeQueue, ReadlineCmd, WString, alt, bind, canonicalize_raw_escapes,
            char_event, key, keys, queue_of, read_all, read_character_matching, self_insert,
            serial,
        };
        use crate::input::InputEventQueuer as _;

        /// The command event of `text`.
        fn command(text: &str) -> CharEvent {
            CharEvent::Command(WString::from(text))
        }

        /// Verifies: REQ-SHELL-127. Technique: state-transition. Oracle: specification.
        #[test]
        fn the_generic_binding_inserts_keys_and_marks_them_for_not_first() {
            let _serial = serial();
            bind(
                vec![],
                KeyNameStyle::Normal,
                &["self-insert-notfirst"],
                None,
            );
            let read = read_all(vec![char_event('x')]);
            assert!(
                matches!(&read[..], [CharEvent::Key(key_event)] if key_event.key.codepoint == 'x' && key_event.input_style == CharInputStyle::NotFirst),
                "{read:?}"
            );
            bind(vec![], KeyNameStyle::Normal, &["self-insert"], None);
            let read = read_all(vec![char_event('y')]);
            assert!(
                matches!(&read[..], [CharEvent::Key(key_event)] if key_event.input_style == CharInputStyle::Normal),
                "{read:?}"
            );
        }

        /// Verifies: REQ-SHELL-127. Technique: state-transition. Oracle: specification.
        #[test]
        fn a_bound_command_runs_with_its_mode_and_a_check_to_exit() {
            let _serial = serial();
            bind(
                keys("x"),
                KeyNameStyle::Normal,
                &["echo hi", "undo"],
                Some(L!("insert")),
            );
            let read = read_all(vec![char_event('x')]);
            assert_eq!(read[0], command("set --global fish_bind_mode insert"));
            assert_eq!(read[1], command("echo hi"));
            assert!(
                matches!(&read[2], CharEvent::Readline(event) if event.cmd == ReadlineCmd::Undo)
            );
            assert_eq!(read[3], CharEvent::from_check_exit());
            assert_eq!(read.len(), 4);
        }

        /// Verifies: REQ-SHELL-127. Technique: decision-table. Oracle: specification.
        #[test]
        fn and_and_or_skip_the_functions_after_them_by_the_last_status() {
            let _serial = serial();
            bind(keys("a"), KeyNameStyle::Normal, &["and", "undo"], None);
            bind(keys("o"), KeyNameStyle::Normal, &["or", "redo"], None);
            let read = read_all(vec![char_event('a'), char_event('o')]);
            // The status is false: "and" skips undo, "or" lets redo run.
            assert!(
                matches!(&read[..], [CharEvent::Readline(event)] if event.cmd == ReadlineCmd::Redo),
                "{read:?}"
            );
        }

        /// Verifies: REQ-SHELL-127. Technique: decision-table. Oracle: specification.
        #[test]
        fn and_runs_the_functions_after_it_on_a_true_status() {
            let _serial = serial();
            bind(keys("a"), KeyNameStyle::Normal, &["and", "undo"], None);
            bind(keys("o"), KeyNameStyle::Normal, &["or", "redo"], None);
            let mut queue = queue_of(vec![char_event('a'), char_event('o')]);
            queue.get_input_data_mut().function_set_status(true);
            let mut read = Vec::new();
            loop {
                match crate::input::InputEventQueuerExt::read_char(&mut queue) {
                    CharEvent::Implicit(ImplicitEvent::Eof) => break,
                    event => read.push(event),
                }
            }
            crate::input::bindings().clear(Some(MODE), true);
            assert!(
                matches!(&read[..], [CharEvent::Readline(event)] if event.cmd == ReadlineCmd::Undo),
                "{read:?}"
            );
        }

        /// Verifies: REQ-SHELL-127. Technique: state-transition. Oracle: specification.
        #[test]
        fn a_jump_takes_the_next_keys_character_as_its_argument() {
            let _serial = serial();
            bind(keys("f"), KeyNameStyle::Normal, &["forward-jump"], None);
            let mut queue = queue_of(vec![
                char_event('f'),
                CharEvent::from_readline(ReadlineCmd::Undo, vec![]),
                char_event('z'),
            ]);
            let first = crate::input::InputEventQueuerExt::read_char(&mut queue);
            let argument = crate::input::InputEventQueuerExt::function_pop_arg(&mut queue);
            let second = crate::input::InputEventQueuerExt::read_char(&mut queue);
            crate::input::bindings().clear(Some(MODE), true);
            assert!(
                matches!(first, CharEvent::Readline(event) if event.cmd == ReadlineCmd::ForwardJump)
            );
            assert_eq!(argument, Some('z'));
            assert!(matches!(second, CharEvent::Readline(event) if event.cmd == ReadlineCmd::Undo));
        }

        /// Verifies: REQ-SHELL-127. Technique: state-transition. Oracle: specification.
        #[test]
        fn get_key_sets_fish_key_to_the_text_of_the_key_it_was_bound_to() {
            let _serial = serial();
            bind(keys("g"), KeyNameStyle::Normal, &["get-key"], None);
            let read = read_all(vec![char_event('g')]);
            assert_eq!(read, [command("set -g fish_key g")]);
            bind(vec![], KeyNameStyle::Normal, &["get-key"], None);
            let mut queue = queue_of(vec![char_event('k')]);
            let read = crate::input::InputEventQueuerExt::read_char(&mut queue);
            let after = crate::input::InputEventQueuerExt::read_char(&mut queue);
            crate::input::bindings().clear(Some(MODE), true);
            assert_eq!(read, command("set -g fish_key k"));
            assert_eq!(after, CharEvent::Implicit(ImplicitEvent::Eof));
        }

        /// Verifies: REQ-SHELL-127. Technique: state-transition. Oracle: specification.
        #[test]
        fn self_insert_reads_the_next_key_and_puts_back_what_came_before_it() {
            let mut queue = queue_of(vec![
                CharEvent::from_readline(ReadlineCmd::Redo, vec![]),
                char_event('k'),
            ]);
            let read = read_character_matching(&mut queue, CharEvent::is_char);
            assert_eq!(read.get_char(), 'k');
            assert!(
                matches!(&queue.queued()[..], [CharEvent::Readline(event)] if event.cmd == ReadlineCmd::Redo)
            );

            let mut queue = queue_of(vec![]);
            let read = self_insert(&mut queue, ReadlineCmd::SelfInsert, vec![char_event('s')]);
            assert_eq!(read.get_char(), 's');
            let read = self_insert(&mut queue, ReadlineCmd::GetKey, vec![]);
            assert_eq!(
                read,
                CharEvent::Implicit(ImplicitEvent::Eof),
                "nothing left to read"
            );
        }

        /// Verifies: REQ-SHELL-125. Technique: state-transition. Oracle: specification.
        #[test]
        fn a_key_no_binding_takes_is_dropped_and_a_torn_sequence_waits() {
            let _serial = serial();
            bind(keys("ab"), KeyNameStyle::Normal, &["echo ab"], None);
            let read = read_all(vec![
                char_event('z'),
                char_event('a'),
                CharEvent::from_check_exit(),
                char_event('b'),
            ]);
            assert_eq!(
                read,
                [
                    CharEvent::from_check_exit(),
                    command("echo ab"),
                    CharEvent::from_check_exit()
                ],
                "z dropped; the check torn into a b comes first, then a b runs"
            );
        }

        /// Verifies: REQ-SHELL-125. Technique: decision-table. Oracle: specification.
        #[test]
        fn an_exact_match_wins_and_a_lone_escape_waits_for_longer_sequences() {
            let _serial = serial();
            bind(
                vec![Key::new(Modifiers::SHIFT, 'a')],
                KeyNameStyle::Normal,
                &["echo shifted"],
                None,
            );
            bind(
                vec![Key::from_raw(key::ESCAPE)],
                KeyNameStyle::Normal,
                &["echo escape"],
                None,
            );
            bind(keys("A"), KeyNameStyle::Normal, &["echo exact"], None);
            let read = read_all(vec![
                char_event('A'),
                CharEvent::from_key(KeyEvent::new_with(
                    Modifiers::default(),
                    false,
                    'A',
                    None,
                    None,
                    ['\0'; 4],
                )),
                CharEvent::from_key(KeyEvent::from(Key::from_raw(key::ESCAPE))),
            ]);
            let commands: Vec<&CharEvent> = read
                .iter()
                .filter(|event| matches!(event, CharEvent::Command(_)))
                .collect();
            assert_eq!(
                commands,
                [
                    &command("echo exact"),
                    &command("echo exact"),
                    &command("echo escape")
                ]
            );

            bind(
                vec![Key::new(Modifiers::SHIFT, 'b')],
                KeyNameStyle::Normal,
                &["echo shifted"],
                None,
            );
            let read = read_all(vec![char_event('B')]);
            assert_eq!(
                read[0],
                command("echo shifted"),
                "a shifted match is kept to the end"
            );
        }

        /// Verifies: REQ-SHELL-125. Technique: decision-table. Oracle: specification.
        #[test]
        fn a_lone_escape_waits_and_the_first_of_equal_matches_is_kept() {
            let _serial = serial();
            let escape = vec![Key::from_raw(key::ESCAPE)];
            bind(
                escape.clone(),
                KeyNameStyle::Normal,
                &["echo user escape"],
                None,
            );
            crate::input::bindings().add(
                escape,
                KeyNameStyle::Normal,
                vec![WString::from("echo preset escape")],
                MODE.to_owned(),
                None,
                false,
                None,
            );
            bind(vec![], KeyNameStyle::Normal, &["self-insert"], None);
            let read = read_all(vec![CharEvent::from_key(KeyEvent::from(Key::from_raw(
                key::ESCAPE,
            )))]);
            crate::input::bindings().clear(Some(MODE), false);
            assert_eq!(read.first(), Some(&command("echo user escape")));
        }

        /// Verifies: REQ-SHELL-125. Technique: decision-table. Oracle: specification.
        #[test]
        fn a_shifted_match_wins_over_one_by_the_base_layout() {
            let _serial = serial();
            // The Cyrillic tse, lower and upper case, on the key of w.
            let (tse, tse_upper) = ('\u{446}', '\u{426}');
            let ctrl_shift = Modifiers {
                ctrl: true,
                shift: true,
                ..Modifiers::default()
            };
            bind(
                vec![Key::new(ctrl_shift, 'w')],
                KeyNameStyle::Normal,
                &["echo base layout"],
                None,
            );
            bind(
                vec![Key::new(Modifiers::CTRL, tse_upper)],
                KeyNameStyle::Normal,
                &["echo shifted"],
                None,
            );
            let event =
                KeyEvent::new_with(ctrl_shift, true, tse, Some(tse_upper), Some('w'), ['\0'; 4]);
            let read = read_all(vec![CharEvent::from_key(event)]);
            assert_eq!(read.first(), Some(&command("echo shifted")));
        }

        /// Verifies: REQ-SHELL-125. Technique: partition. Oracle: specification.
        #[test]
        fn a_key_in_a_mode_without_bindings_is_dropped() {
            let _serial = serial();
            assert_eq!(read_all(vec![char_event('z')]), [] as [CharEvent; 0]);
        }

        /// Verifies: REQ-SHELL-113. Technique: state-transition. Oracle: specification.
        #[test]
        fn a_raw_sequence_binding_matches_the_characters_the_keys_were_sent_by() {
            let _serial = serial();
            let raw = KeyNameStyle::RawEscapeSequence;
            bind(
                canonicalize_raw_escapes(keys("\x1b[A")),
                raw.clone(),
                &["echo up"],
                None,
            );
            bind(vec![alt('x')], raw.clone(), &["echo alt-x"], None);
            bind(
                vec![Key::from_raw(key::ESCAPE), alt('y')],
                raw.clone(),
                &["echo escape alt-y"],
                None,
            );
            bind(
                canonicalize_raw_escapes(keys("\x1b")),
                raw,
                &["echo escape"],
                None,
            );
            let sent =
                |key: Key, seq: &str| CharEvent::from_key_seq(KeyEvent::from(key), seq.into());
            let read = read_all(vec![
                sent(Key::from_raw(key::UP), "\x1b[A"),
                sent(alt('x'), "\x1bx"),
                sent(Key::from_raw(key::ESCAPE), "\x1b"),
                sent(Key::from_raw('x'), "x"),
                sent(alt(key::ESCAPE), "\x1b\x1b"),
                sent(Key::from_raw('y'), "y"),
                sent(Key::from_raw(key::DOWN), "\x1b[B"),
            ]);
            let commands: Vec<&CharEvent> = read
                .iter()
                .filter(|event| matches!(event, CharEvent::Command(_)))
                .collect();
            assert_eq!(
                commands,
                [
                    &command("echo up"),
                    &command("echo alt-x"),
                    &command("echo alt-x"),
                    &command("echo escape alt-y"),
                ],
                "the escape of down's sequence alone does not take the whole key: {read:?}"
            );

            // An escape with nothing after it within the escape delay is the escape key.
            bind(
                canonicalize_raw_escapes(keys("\x1b[A")),
                KeyNameStyle::RawEscapeSequence,
                &["echo up"],
                None,
            );
            bind(
                vec![alt('x')],
                KeyNameStyle::RawEscapeSequence,
                &["echo alt-x"],
                None,
            );
            bind(
                canonicalize_raw_escapes(keys("\x1b")),
                KeyNameStyle::RawEscapeSequence,
                &["echo escape"],
                None,
            );
            let mut queue = PipeQueue::reading(b"");
            queue.bind_mode = MODE.to_owned();
            queue.push_back(sent(Key::from_raw(key::ESCAPE), "\x1b"));
            let read = crate::input::InputEventQueuerExt::read_char(&mut queue);
            crate::input::bindings().clear(Some(MODE), true);
            assert_eq!(read, command("echo escape"));
        }
    }
}
