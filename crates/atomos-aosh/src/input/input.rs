// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/input/input.rs`; the background colour atomos's
//! own, the WSL workaround cut, its names by atomos's rules and its tests run
//! on a pipe.
//!
//! The input events and their queue: what the terminal sends, read byte by byte while signals
//! wait, decoded into keys and terminal answers, and held back while a terminal query waits.

use std::{
    collections::VecDeque,
    os::fd::RawFd,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use atomos_aosh_common::read_blocked;
use atomos_aosh_feature_flags::{FeatureFlag, feature_test};
use nix::errno::Errno;
use nix::sys::signal::{SigSet, SigmaskHow, pthread_sigmask};

use super::{
    BackgroundColour,
    binding::{DEFAULT_BIND_MODE, ReadlineCmd},
    decode::{DisplayBytes, LONG_READ_TIMEOUT, on_byte_read},
};
use crate::{
    common::shell_modes,
    env::{EnvStack, Environment as _},
    fd_readable_set::{FdReadableSet, Timeout},
    flog::{FloggableDebug, flog},
    key::{self, Key, Modifiers, ViewportPosition, char_to_symbol},
    prelude::*,
    reader::reader_test_and_clear_interrupted,
    universal_notifier::{UniversalNotifier, default_notifier},
    wutil::{fish_is_pua, fish_wcstol},
};

/// A readline command, with the key events that triggered it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ReadlineCmdEvent {
    /// The readline command.
    pub(crate) cmd: ReadlineCmd,
    /// The triggering key events.
    /// Note that the generic self-insert case does not have any characters, so this would be empty.
    /// This is also empty for invalid Unicode code points, which produce multiple characters.
    pub(crate) key_events: Vec<CharEvent>,
}

/// A key, how its text goes into the command line, and the characters that sent it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct KeyInputEvent {
    /// The key.
    pub(crate) key: KeyEvent,
    /// The style to use when inserting characters into the command line.
    pub(crate) input_style: CharInputStyle,
    /// The sequence of characters in the input mapping which generated this event.
    /// Note that the generic self-insert case does not have any characters, so this would be empty.
    /// This is also empty for invalid Unicode code points, which produce multiple characters.
    pub(crate) seq: WString,
}

/// An event that has no user-visible representation.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum ImplicitEvent {
    /// end-of-file was reached.
    Eof,
    /// An event was handled internally, or an interrupt was received. Check to see if the reader
    /// loop should exit.
    CheckExit,
    /// Our terminal window gained focus.
    FocusIn,
    /// Our terminal window lost focus.
    FocusOut,
    /// Mouse left click.
    MouseLeft(ViewportPosition),
    /// Terminal colour theme change (light/dark mode).
    NewColourTheme,
    /// Window height changed.
    NewWindowHeight,
}

/// The terminal's answer to a query.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum QueryResponse {
    /// The answer to the primary device attribute query (DA1), which ends every query.
    PrimaryDeviceAttribute,
    /// The terminal's background colour (OSC 11).
    BackgroundColour(BackgroundColour),
    /// The cursor's position (CPR).
    CursorPosition(ViewportPosition),
}

/// How a terminal query ended.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum QueryResultEvent {
    /// The terminal answered.
    Response(QueryResponse),
    /// The terminal did not answer in time.
    Timeout,
    /// Canceled with ctrl-c.
    Interrupted,
}

/// An input event.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum CharEvent {
    /// A character was entered.
    Key(KeyInputEvent),

    /// A readline event.
    Readline(ReadlineCmdEvent),

    /// A shell command.
    Command(WString),

    /// Any event that has no user-visible representation.
    Implicit(ImplicitEvent),

    /// The end of a terminal query.
    QueryResult(QueryResultEvent),
}
impl FloggableDebug for CharEvent {}

impl CharEvent {
    /// Whether this is a key.
    pub(crate) fn is_char(&self) -> bool {
        matches!(self, CharEvent::Key(_))
    }

    /// Whether this is a readline command or a shell command.
    pub(crate) fn is_readline_or_command(&self) -> bool {
        matches!(self, CharEvent::Readline(_) | CharEvent::Command(_))
    }

    /// The key's code point; the event is a key.
    #[cfg(test)]
    pub(crate) fn get_char(&self) -> char {
        self.get_key().expect("a key event").key.codepoint
    }

    /// The key, if this is one.
    pub(crate) fn get_key(&self) -> Option<&KeyInputEvent> {
        match self {
            CharEvent::Key(kevt) => Some(kevt),
            _ => None,
        }
    }

    /// The key, if this is one, to change.
    pub(crate) fn get_key_mut(&mut self) -> Option<&mut KeyInputEvent> {
        match self {
            CharEvent::Key(kevt) => Some(kevt),
            _ => None,
        }
    }

    /// The readline command, if this is one.
    #[cfg(test)]
    pub(crate) fn get_readline(&self) -> Option<ReadlineCmd> {
        match self {
            CharEvent::Readline(readline) => Some(readline.cmd),
            _ => None,
        }
    }

    /// The shell command, if this is one.
    #[cfg(test)]
    pub(crate) fn get_command(&self) -> Option<&wstr> {
        match self {
            CharEvent::Command(command) => Some(command),
            _ => None,
        }
    }

    /// The key of a code point, without modifiers.
    #[cfg(test)]
    pub(crate) fn from_char(character: char) -> CharEvent {
        Self::from_key(KeyEvent::from_raw(character))
    }

    /// The key event, sent by no characters.
    pub(crate) fn from_key(key: KeyEvent) -> CharEvent {
        Self::from_key_seq(key, WString::new())
    }

    /// The key event, sent by the characters `seq`.
    pub(crate) fn from_key_seq(key: KeyEvent, seq: WString) -> CharEvent {
        CharEvent::Key(KeyInputEvent {
            key,
            input_style: CharInputStyle::Normal,
            seq,
        })
    }

    /// The readline command, triggered by `key_events`.
    pub(crate) fn from_readline(cmd: ReadlineCmd, key_events: Vec<CharEvent>) -> CharEvent {
        Self::Readline(ReadlineCmdEvent { cmd, key_events })
    }

    /// The event asking the reader to check whether it should exit.
    pub(crate) fn from_check_exit() -> CharEvent {
        CharEvent::Implicit(ImplicitEvent::CheckExit)
    }
}

/// The text a key sends, up to four code points, the rest zero.
type Text = [char; 4];

/// A key as the terminal reported it: the key, and what the kitty keyboard protocol adds.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct KeyEvent {
    /// The key.
    pub(crate) key: Key,
    /// Whether the terminal named the modifiers (kitty), rather than them being implied.
    pub(crate) explicit_modifiers: bool,
    /// The code point the key has with shift, or zero.
    pub(crate) shifted_codepoint: char,
    /// The code point of the key in the standard (US) layout, or zero.
    base_layout_codepoint: char,
    /// The text the key sends.
    pub(crate) associated_text: Text,
}

/// The code points of a key's text.
pub(crate) type CharIterator =
    std::iter::TakeWhile<std::array::IntoIter<char, 4>, fn(&char) -> bool>;

impl KeyEvent {
    /// The key with `modifiers`.
    pub(super) fn new(modifiers: Modifiers, codepoint: char) -> Self {
        Self::from(Key::new(modifiers, codepoint))
    }

    /// The key with everything the kitty keyboard protocol reports.
    pub(super) fn new_with(
        modifiers: Modifiers,
        explicit_modifiers: bool,
        codepoint: char,
        shifted_key: Option<char>,
        base_layout_key: Option<char>,
        associated_text: Text,
    ) -> Self {
        Self {
            key: Key::new(modifiers, codepoint),
            explicit_modifiers,
            shifted_codepoint: shifted_key.unwrap_or_default(),
            base_layout_codepoint: base_layout_key.unwrap_or_default(),
            associated_text,
        }
    }

    /// The key of a code point as sent (a control character is the control key).
    pub(super) fn from_raw(codepoint: char) -> Self {
        Self::from(Key::from_raw(codepoint))
    }

    /// The key of a single byte.
    pub(crate) fn from_single_byte(byte: u8) -> Self {
        Self::from(Key::from_single_byte(byte))
    }

    /// The text the key inserts: its associated text, or else its code point's.
    pub(crate) fn text_to_insert(&self) -> Option<CharIterator> {
        let until_zero = |text: Text| {
            Some(
                text.into_iter()
                    .take_while((|character| *character != '\0') as fn(&char) -> bool),
            )
        };
        if self.associated_text[0] != '\0' {
            return until_zero(self.associated_text);
        }
        until_zero([self.codepoint_text()?, '\0', '\0', '\0'])
    }

    /// The character the key inserts: none for a modified key, a named key's character.
    pub(crate) fn codepoint_text(&self) -> Option<char> {
        let mut modifiers = self.modifiers;
        let mut character = self.codepoint;
        if self.shifted_codepoint != '\0' && modifiers.shift {
            modifiers.shift = false;
            character = self.shifted_codepoint;
        }
        if modifiers.is_some() {
            return None;
        }
        match character {
            key::SPACE => Some(' '),
            key::ENTER => Some('\n'),
            key::TAB => Some('\t'),
            _ if fish_is_pua(character) || u32::from(character) <= 27 => None,
            _ => Some(character),
        }
    }

    /// The key's code point in the standard layout, for a modified key that has one.
    pub(crate) fn base_layout_codepoint(&self) -> Option<char> {
        (self.modifiers.is_some() && self.base_layout_codepoint != '\0')
            .then_some(self.base_layout_codepoint)
    }
}

impl From<Key> for KeyEvent {
    fn from(key: Key) -> Self {
        Self::new_with(
            key.modifiers,
            false,
            key.codepoint,
            None,
            None,
            Text::default(),
        )
    }
}

impl std::ops::Deref for KeyEvent {
    type Target = Key;
    fn deref(&self) -> &Self::Target {
        &self.key
    }
}

impl std::ops::DerefMut for KeyEvent {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.key
    }
}

/// Hackish: the input style, which describes how char events (only) are applied to the command
/// line. Note this is set only after applying bindings; it is not set from `readb()`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum CharInputStyle {
    /// Insert characters normally.
    Normal,

    /// Insert characters only if the cursor is not at the beginning. Otherwise, discard them.
    NotFirst,
}

/// Time in milliseconds to wait for another byte to be available for reading
/// after \x1B is read before assuming that escape key was pressed, and not an
/// escape sequence.
const WAIT_ON_ESCAPE_DEFAULT: u64 = 30;
/// The escape delay in force, in milliseconds.
static WAIT_ON_ESCAPE_MS: AtomicU64 = AtomicU64::new(WAIT_ON_ESCAPE_DEFAULT);

/// The sequence key delay meaning "wait as long as it takes".
const WAIT_ON_SEQUENCE_KEY_INFINITE: u64 = u64::MAX;
/// The sequence key delay in force, in milliseconds.
static WAIT_ON_SEQUENCE_KEY_MS: AtomicU64 = AtomicU64::new(WAIT_ON_SEQUENCE_KEY_INFINITE);

/// A delay in milliseconds as a variable gives it: an integer from 10 to 4999.
fn read_delay(text: &wstr) -> Option<u64> {
    match fish_wcstol(text) {
        Ok(milliseconds) if (10..5000).contains(&milliseconds) => Some(milliseconds.unsigned_abs()),
        _ => None,
    }
}

/// Sets `delay` from the variable `name`: `unset` without it, unchanged with a warning for a
/// value [`read_delay`] refuses.
fn update_delay(vars: &EnvStack, name: &wstr, delay: &AtomicU64, unset: u64) {
    let Some(variable) = vars.get_unless_empty(name) else {
        delay.store(unset, Ordering::Relaxed);
        return;
    };
    let value = variable.as_string();
    if let Some(milliseconds) = read_delay(&value) {
        delay.store(milliseconds, Ordering::Relaxed);
    } else {
        eprintf!(
            "ignoring %s: value '%s' is not an integer or is < 10 or >= 5000 ms\n",
            name,
            value
        );
    }
}

/// Update the escape delay in response to the `fish_escape_delay_ms` user variable being
/// set.
pub(crate) fn update_wait_on_escape_ms(vars: &EnvStack) {
    update_delay(
        vars,
        L!("fish_escape_delay_ms"),
        &WAIT_ON_ESCAPE_MS,
        WAIT_ON_ESCAPE_DEFAULT,
    );
}

/// Update the sequence key delay in response to the `fish_sequence_key_delay_ms` user
/// variable being set.
pub(crate) fn update_wait_on_sequence_key_ms(vars: &EnvStack) {
    update_delay(
        vars,
        L!("fish_sequence_key_delay_ms"),
        &WAIT_ON_SEQUENCE_KEY_MS,
        WAIT_ON_SEQUENCE_KEY_INFINITE,
    );
}

/// A data type used by the input machinery.
#[derive(Debug, Default)]
pub(crate) struct InputData {
    /// The file descriptor from which we read input, often stdin.
    pub(crate) in_fd: RawFd,

    /// Queue of unread characters.
    pub(crate) queue: VecDeque<CharEvent>,

    /// The current paste buffer, if any.
    pub(crate) paste_buffer: Option<Vec<u8>>,

    /// The arguments to the most recently invoked input function.
    pub(crate) input_function_args: Vec<char>,

    /// The return status of the most recently invoked input function.
    pub(crate) function_status: bool,

    /// Transient storage to avoid repeated allocations.
    pub(crate) event_storage: Vec<CharEvent>,

    /// How long to wait for responses for TTY queries.
    pub(crate) blocking_query_timeout: Option<Duration>,

    /// If set, events will be buffered until the query finishes.
    pub(crate) blocking_query: Option<TerminalQuery>,
}

impl InputData {
    /// Construct from the fd from which to read.
    pub(crate) fn new(in_fd: RawFd, blocking_query_timeout: Option<Duration>) -> Self {
        Self {
            in_fd,
            blocking_query_timeout,
            ..Self::default()
        }
    }

    /// Enqueue a char event to the queue of unread characters that `readch` will return before
    /// actually reading from fd 0.
    pub(crate) fn queue_char(&mut self, event: CharEvent) {
        self.queue.push_back(event);
    }

    /// Sets the return status of the most recently executed input function.
    pub(crate) fn function_set_status(&mut self, status: bool) {
        self.function_status = status;
    }
}

/// The background colour query: its answer, once there.
#[derive(Debug, Clone, PartialEq, Default)]
pub(crate) struct BackgroundColourQuery {
    /// The colour the terminal answered.
    pub(crate) result: Option<BackgroundColour>,
}

/// Why the cursor position was asked for.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum CursorPositionQueryReason {
    /// A new prompt is drawn.
    NewPrompt,
    /// The window's height changed.
    WindowHeightChange,
}

/// The cursor position query: why, and its answer once there.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct CursorPositionQuery {
    /// Why the position was asked for.
    pub(crate) reason: CursorPositionQueryReason,
    /// The position the terminal answered.
    pub(crate) result: Option<ViewportPosition>,
}

impl CursorPositionQuery {
    /// The query asked for `reason`, not yet answered.
    pub(crate) fn new(reason: CursorPositionQueryReason) -> Self {
        Self {
            reason,
            result: None,
        }
    }
}

/// The queries asked again while the Shell runs.
#[derive(Debug, Clone, PartialEq, Default)]
pub(crate) struct RecurrentQuery {
    /// The background colour, if asked for.
    pub(crate) background_colour: Option<BackgroundColourQuery>,
    /// The cursor position, if asked for.
    pub(crate) cursor_position: Option<CursorPositionQuery>,
}

/// A terminal query the Shell waits for.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum TerminalQuery {
    /// The queries at start-up.
    Initial,
    /// The queries asked again.
    Recurrent(RecurrentQuery),
}

/// Whether `event` waits while a terminal query does: everything that runs code does.
pub(super) fn is_event_blocked_when_querying(event: &CharEvent) -> bool {
    use ImplicitEvent::{CheckExit, Eof};
    match event {
        CharEvent::QueryResult(_) | CharEvent::Implicit(CheckExit | Eof) => false,
        CharEvent::Key(_)
        | CharEvent::Readline(_)
        | CharEvent::Command(_)
        | CharEvent::Implicit(_) => {
            true // No code execution while blocked.
        }
    }
}

/// A trait which knows how to produce a stream of input events.
/// Note this is conceptually a "base class" with override points.
pub(crate) trait InputEventQueuer {
    /// Return the next event in the queue, or none if the queue is empty.
    fn try_pop(&mut self) -> Option<CharEvent> {
        if self.is_blocked_querying()
            && is_event_blocked_when_querying(self.get_input_data().queue.front()?)
        {
            return None;
        }
        self.get_input_data_mut().queue.pop_front()
    }

    /// Read the next event, such as a UTF-8-encoded codepoint.
    fn readch(&mut self) -> CharEvent {
        loop {
            // Do we have something enqueued already?
            // Note this may be initially true, or it may become true through calls to
            // iothread_service_main() or env_universal_barrier() below.
            if let Some(event) = self.try_pop() {
                return event;
            }

            // We are going to block; but first allow any override to inject events.
            self.prepare_to_select();
            if let Some(event) = self.try_pop() {
                return event;
            }

            let timeout = if self.is_blocked_querying() {
                self.get_input_data()
                    .blocking_query_timeout
                    .map_or(Timeout::Forever, Timeout::Duration)
            } else {
                Timeout::Forever
            };
            match next_input_event(
                self.get_in_fd(),
                self.get_ioport_fd(),
                timeout,
                self.notifier(),
            ) {
                InputEventTrigger::Eof => {
                    return CharEvent::Implicit(ImplicitEvent::Eof);
                }
                InputEventTrigger::Interrupted => self.select_interrupted(),
                InputEventTrigger::UvarNotified => self.uvar_change_notified(),
                InputEventTrigger::IOPortNotified => self.ioport_notified(),
                InputEventTrigger::Byte(read_byte) => on_byte_read(self, read_byte),
                InputEventTrigger::TimeoutElapsed => {
                    return CharEvent::QueryResult(QueryResultEvent::Timeout);
                }
            }
        }
    }

    /// Like `readch()`, waiting at most the escape delay for the next event.
    fn readch_timed_esc(&mut self) -> Option<CharEvent> {
        self.readch_timed(Duration::from_millis(
            WAIT_ON_ESCAPE_MS.load(Ordering::Relaxed),
        ))
    }

    /// Like `readch()`, waiting at most the sequence key delay for the next event, if one is set.
    fn readch_timed_sequence_key(&mut self) -> Option<CharEvent> {
        let wait_on_sequence_key_ms = WAIT_ON_SEQUENCE_KEY_MS.load(Ordering::Relaxed);
        if wait_on_sequence_key_ms == WAIT_ON_SEQUENCE_KEY_INFINITE {
            return Some(self.readch());
        }
        self.readch_timed(Duration::from_millis(wait_on_sequence_key_ms))
    }

    /// Like `readch()`, except it will wait at most `wait_time` for a character to be available
    /// for reading.
    /// Return None on timeout, the event on success.
    fn readch_timed(&mut self, wait_time: Duration) -> Option<CharEvent> {
        if let Some(event) = self.try_pop() {
            return Some(event);
        }
        check_fd_readable(self.get_in_fd(), wait_time).then(|| self.readch())
    }

    /// Return the fd from which to read.
    fn get_in_fd(&self) -> RawFd {
        self.get_input_data().in_fd
    }

    /// Return the fd of the IO port, or -1 if none.
    fn get_ioport_fd(&self) -> RawFd {
        -1
    }

    /// The notifier of universal variable changes the wait listens to.
    fn notifier(&self) -> &'static dyn UniversalNotifier {
        default_notifier()
    }

    /// Return the input data. This is to be implemented by the concrete type.
    fn get_input_data(&self) -> &InputData;

    /// Return the input data, to change. This is to be implemented by the concrete type.
    fn get_input_data_mut(&mut self) -> &mut InputData;

    // Support for "bracketed paste"
    // The way it works is that we acknowledge our support by printing
    // \e\[?2004h
    // then the terminal will "bracket" every paste in
    // \e\[200~ and \e\[201~
    // Every character in between those two will be part of the paste and should not cause a binding to execute (like \n executing commands).
    //
    // We enable it after every command and disable it before, see the terminal protocols logic.
    //
    // Support for this seems to be ubiquitous - emacs enables it unconditionally (!) since 25.1
    // (though it only supports it since then, it seems to be the last term to gain support).
    //
    // See http://thejh.net/misc/website-terminal-copy-paste.

    /// A paste begins: its bytes are kept, not read as keys.
    fn paste_start_buffering(&mut self) {
        self.get_input_data_mut().paste_buffer = Some(Vec::new());
    }

    /// Whether a paste is being kept.
    fn paste_is_buffering(&self) -> bool {
        self.get_input_data().paste_buffer.is_some()
    }

    /// Keeps a byte of the paste; without a paste there is nothing to keep it in.
    fn paste_push_char(&mut self, byte: u8) {
        if let Some(buffer) = self.get_input_data_mut().paste_buffer.as_mut() {
            buffer.push(byte);
        }
    }

    /// The paste ends.
    fn paste_commit(&mut self) {
        self.get_input_data_mut().paste_buffer = None;
    }

    /// Enqueue a character or a readline function to the queue of unread characters that
    /// readch will return before actually reading from fd 0.
    fn push_back(&mut self, event: CharEvent) {
        self.get_input_data_mut().queue.push_back(event);
    }

    /// Add a character or a readline function to the front of the queue of unread characters.  This
    /// will be the next character returned by readch.
    fn push_front(&mut self, event: CharEvent) {
        self.get_input_data_mut().queue.push_front(event);
    }

    /// Find the first sequence of non-char events, and promote them to the front.
    fn promote_interruptions_to_front(&mut self) {
        // Find the first sequence of non-char events.
        // EOF is considered a char: we don't want to pull EOF in front of real chars.
        let queue = &mut self.get_input_data_mut().queue;
        let is_char = |event: &CharEvent| {
            event.is_char() || matches!(event, CharEvent::Implicit(ImplicitEvent::Eof))
        };
        // Find the index of the first non-char event.
        // If there's none, we're done.
        let Some(first) = queue.iter().position(|event| !is_char(event)) else {
            return;
        };
        let last = queue
            .range(first..)
            .position(is_char)
            .map_or(queue.len(), |offset| offset + first);
        // Move the non-char events to the front, retaining their order.
        let interruptions: Vec<CharEvent> = queue.drain(first..last).collect();
        for interruption in interruptions.into_iter().rev() {
            queue.push_front(interruption);
        }
    }

    /// Add multiple readline events to the front of the queue of unread characters.
    /// The order of the provided events is not changed, i.e. they are not inserted in reverse
    /// order. That is, the first element in evts will be the first element returned.
    fn insert_front<I>(&mut self, events: I)
    where
        I: IntoIterator<Item = CharEvent>,
        I::IntoIter: DoubleEndedIterator,
    {
        let queue = &mut self.get_input_data_mut().queue;
        let reversed = events.into_iter().rev();
        queue.reserve(reversed.size_hint().0);
        for event in reversed {
            queue.push_front(event);
        }
    }

    /// Forget all enqueued readline events in the front of the queue.
    fn drop_leading_readline_events(&mut self) {
        let queue = &mut self.get_input_data_mut().queue;
        while queue.front().is_some_and(CharEvent::is_readline_or_command) {
            queue.pop_front();
        }
    }

    /// The terminal query waited for, to change.
    fn blocking_query_mut(&mut self) -> &mut Option<TerminalQuery> {
        &mut self.get_input_data_mut().blocking_query
    }

    /// Whether a terminal query is waited for.
    fn is_blocked_querying(&self) -> bool {
        self.get_input_data().blocking_query.is_some()
    }

    /// Override point for when we are about to (potentially) block in `select()`. The default does
    /// nothing.
    fn prepare_to_select(&mut self) {}

    /// Called when `select()` is interrupted by a signal.
    fn select_interrupted(&mut self);

    /// Puts the terminal's interrupt key (VINTR) in front, or ends a waited-for query with it.
    fn enqueue_interrupt_key(&mut self) {
        let vintr = shell_modes().control_chars[libc::VINTR];
        self.enqueue_interrupt(vintr);
    }

    /// Puts the interrupt key `vintr` in front, or ends a waited-for query with it; a zero
    /// `vintr` (none set) does nothing.
    fn enqueue_interrupt(&mut self, vintr: u8) {
        if vintr == 0 {
            return;
        }
        if stop_query(self.blocking_query_mut()) {
            flog!(
                reader,
                "Received interrupt, giving up on waiting for terminal response"
            );
            self.get_input_data_mut().queue.clear();
            self.push_front(CharEvent::QueryResult(QueryResultEvent::Interrupted));
        } else {
            self.push_front(CharEvent::from_key(KeyEvent::from_single_byte(vintr)));
        }
    }

    /// Override point for when `select()` is interrupted by the universal variable notifier.
    /// The default does nothing.
    fn uvar_change_notified(&mut self) {}

    /// Override point for when the ioport is ready.
    /// The default does nothing.
    fn ioport_notified(&mut self) {}

    /// Get the function status.
    fn function_status(&self) -> bool {
        self.get_input_data().function_status
    }

    /// The next byte of a control sequence, appended to `buffer`, if it comes in time.
    fn read_sequence_byte(&mut self, buffer: &mut Vec<u8>) -> Option<u8> {
        let strict = feature_test(FeatureFlag::OmitTermWorkarounds);
        let slow = self.paste_is_buffering() || self.is_blocked_querying();
        self.read_sequence_byte_within(buffer, sequence_byte_wait(strict, slow), strict)
    }

    /// The next byte of a control sequence, appended to `buffer`, if it comes within `wait`;
    /// `strict` logs an incomplete sequence as an error.
    fn read_sequence_byte_within(
        &mut self,
        buffer: &mut Vec<u8>,
        wait: Duration,
        strict: bool,
    ) -> Option<u8> {
        let fd = self.get_in_fd();
        if !check_fd_readable(fd, wait) {
            flog!(
                reader,
                format!("Incomplete escape sequence: {}", DisplayBytes(buffer))
            );
            if buffer != b"\x1b" && strict {
                flog!(
                    error,
                    format!(
                        "Incomplete escape sequence seen (logging because omit-term-workarounds is on): {}",
                        DisplayBytes(buffer)
                    )
                );
            }
            return None;
        }
        let next = readb(fd)?;
        buffer.push(next);
        Some(next)
    }

    /// Return if we have any lookahead.
    #[cfg(test)]
    fn has_lookahead(&self) -> bool {
        !self.get_input_data().queue.is_empty()
    }

    /// The bind mode whose bindings the keys are matched against.
    fn get_bind_mode(&self) -> WString;
}

/// How long the next byte of a control sequence is waited for: long where the terminal is
/// trusted (`strict`), else the historical 300 ms in a paste or a query (`slow`) and the escape
/// delay's default elsewhere.
fn sequence_byte_wait(strict: bool, slow: bool) -> Duration {
    if strict {
        LONG_READ_TIMEOUT
    } else if slow {
        Duration::from_millis(300)
    } else {
        Duration::from_millis(WAIT_ON_ESCAPE_DEFAULT)
    }
}

/// What ended a wait for input, from [`next_input_event`].
#[derive(Debug, PartialEq)]
pub(super) enum InputEventTrigger {
    /// A byte was successfully read.
    Byte(u8),

    /// The in fd has been closed.
    Eof,

    /// `select()` was interrupted by a signal.
    Interrupted,

    /// Our uvar notifier reported a change (either through `poll()` or its fd).
    UvarNotified,

    /// Our ioport reported a change, so service main thread requests.
    IOPortNotified,

    /// No file descriptor was ready within the query timeout.
    TimeoutElapsed,
}

/// Reads one byte from `in_fd`; none when the terminal has been closed.
pub(super) fn readb(in_fd: RawFd) -> Option<u8> {
    let mut byte = [0_u8];
    if read_blocked(in_fd, &mut byte) != Ok(1) {
        // The terminal has been closed.
        return None;
    }
    flog!(
        reader,
        "Read byte",
        char_to_symbol(char::from(byte[0]), true)
    );
    Some(byte[0])
}

/// What a failed wait means: a signal interrupted it, or a file descriptor is gone.
fn failed_wait(errno: Errno) -> InputEventTrigger {
    match errno {
        // A signal.
        Errno::EINTR | Errno::EAGAIN => InputEventTrigger::Interrupted,
        // Some fd was invalid, so probably the tty has been closed.
        _ => InputEventTrigger::Eof,
    }
}

/// Waits on three fds: input (e.g. stdin), the ioport notifier fd (for main thread requests),
/// and the uvar notifier, and returns either the byte which was read, or what else ended the
/// wait.
pub(super) fn next_input_event(
    in_fd: RawFd,
    ioport_fd: RawFd,
    timeout: Timeout,
    notifier: &dyn UniversalNotifier,
) -> InputEventTrigger {
    let mut fdset = FdReadableSet::new();
    loop {
        fdset.clear();
        fdset.add(in_fd);

        // Add the completion ioport (possibly -1 - a no-op).
        fdset.add(ioport_fd);

        // Get the uvar notifier fd (possibly none).
        let notifier_fd = notifier.notification_fd();
        if let Some(notifier_fd) = notifier_fd {
            fdset.add(notifier_fd);
        }

        // Here's where we wait.
        let ready = fdset.check_readable(timeout);
        if ready < 0 {
            return failed_wait(Errno::last());
        }
        if ready == 0 {
            return InputEventTrigger::TimeoutElapsed;
        }

        // The wait did not fail, so we may have a readable fd.
        // The priority order is: uvars, stdin, ioport.
        // Check to see if we want a universal variable barrier.
        if notifier_fd.is_some_and(|notifier_fd| {
            fdset.test(notifier_fd) && notifier.notification_fd_became_readable(notifier_fd)
        }) {
            return InputEventTrigger::UvarNotified;
        }

        // Check stdin.
        if fdset.test(in_fd) {
            return readb(in_fd).map_or(InputEventTrigger::Eof, InputEventTrigger::Byte);
        }

        // Check for iothread completions only if there is no data to be read from the stdin.
        // This gives priority to the foreground.
        if fdset.test(ioport_fd) {
            return InputEventTrigger::IOPortNotified;
        }
    }
}

/// Whether `in_fd` becomes readable within `timeout`. We are not prepared to handle a signal
/// immediately; we only want to know if we get input on our fd before the timeout. So all
/// signals wait while we do (as pselect with a full mask does); we will handle signals before
/// the next call to `readch()`. A wait that fails reads as nothing readable.
fn check_fd_readable(in_fd: RawFd, timeout: Duration) -> bool {
    let mut previous = SigSet::empty();
    let held = pthread_sigmask(
        SigmaskHow::SIG_SETMASK,
        Some(&SigSet::all()),
        Some(&mut previous),
    );
    let mut set = FdReadableSet::new();
    set.add(in_fd);
    let readable = set.check_readable(Timeout::Duration(timeout)) > 0 && set.test(in_fd);
    // Setting back the mask that was read fails only for an invalid `how`, and SIG_SETMASK is
    // one.
    _ = held.and_then(|()| pthread_sigmask(SigmaskHow::SIG_SETMASK, Some(&previous), None));
    readable
}

/// Ends the terminal query waited for; whether there was one.
pub(crate) fn stop_query(query: &mut Option<TerminalQuery>) -> bool {
    query.take().is_some()
}

/// A simple, concrete implementation of `InputEventQueuer`.
#[derive(Debug)]
pub(crate) struct InputEventQueue {
    /// The queue's data.
    data: InputData,
}

impl InputEventQueue {
    /// The queue reading from `in_fd`.
    pub(crate) fn new(in_fd: RawFd, blocking_query_timeout: Option<Duration>) -> Self {
        Self {
            data: InputData::new(in_fd, blocking_query_timeout),
        }
    }
}

impl InputEventQueuer for InputEventQueue {
    fn get_input_data(&self) -> &InputData {
        &self.data
    }

    fn get_input_data_mut(&mut self) -> &mut InputData {
        &mut self.data
    }

    fn select_interrupted(&mut self) {
        if reader_test_and_clear_interrupted() != 0 {
            self.enqueue_interrupt_key();
        }
    }

    /// A plain queue reads keys, not bindings' modes: it is in the default one.
    fn get_bind_mode(&self) -> WString {
        DEFAULT_BIND_MODE.to_owned()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::{
        os::fd::{AsRawFd as _, OwnedFd, RawFd},
        sync::atomic::{AtomicBool, AtomicU64, Ordering},
        time::Duration,
    };

    use atomos_aosh_feature_flags::{FeatureFlag, with_overridden_feature};
    use nix::{
        errno::Errno,
        sys::{
            signal::{SigEvent, SigevNotify, Signal},
            time::TimeSpec,
            timer::{Expiration, Timer, TimerSetTimeFlags},
        },
        time::ClockId,
        unistd::gettid,
    };

    use super::{
        CharEvent, CursorPositionQuery, CursorPositionQueryReason, ImplicitEvent, InputData,
        InputEventQueue, InputEventQueuer, InputEventTrigger, KeyEvent, QueryResultEvent,
        ReadlineCmd, RecurrentQuery, TerminalQuery, WAIT_ON_ESCAPE_DEFAULT, WAIT_ON_ESCAPE_MS,
        WAIT_ON_SEQUENCE_KEY_INFINITE, WAIT_ON_SEQUENCE_KEY_MS, check_fd_readable, failed_wait,
        is_event_blocked_when_querying, next_input_event, read_delay, readb, sequence_byte_wait,
        stop_query, update_delay, update_wait_on_escape_ms, update_wait_on_sequence_key_ms,
    };
    use crate::input::LONG_READ_TIMEOUT;
    use crate::{
        env::{EnvMode, EnvSetMode, EnvStack, EnvStackSetResult},
        fd_readable_set::Timeout,
        key::{self, Key, Modifiers},
        prelude::{L, WString},
        reader::signal_safe_reader_handle_sigint,
        signal::{signal_reset_handlers, signal_set_handlers},
        tests::prelude::{serial, test_init},
        universal_notifier::{NullNotifier, UniversalNotifier},
    };

    /// The query timeout the tests' queues wait, and the interval of the tests' signals.
    const WAIT: Duration = Duration::from_millis(10);

    /// A pipe: the end the queue reads, and the end the test writes.
    #[derive(Debug)]
    pub(crate) struct Pipe {
        /// The end read from.
        reading: OwnedFd,
        /// The end written to, until closed.
        writing: Option<OwnedFd>,
    }

    impl Pipe {
        /// A new pipe holding `bytes`.
        pub(crate) fn holding(bytes: &[u8]) -> Self {
            let (reading, writing) = nix::unistd::pipe().expect("a pipe opens");
            let pipe = Self {
                reading,
                writing: Some(writing),
            };
            pipe.write(bytes);
            pipe
        }

        /// The end read from, as a raw fd.
        pub(crate) fn fd(&self) -> RawFd {
            self.reading.as_raw_fd()
        }

        /// Writes `bytes` into the pipe, while it is open.
        pub(crate) fn write(&self, bytes: &[u8]) {
            if let Some(writing) = &self.writing {
                let written = nix::unistd::write(writing, bytes).expect("the pipe takes bytes");
                assert_eq!(written, bytes.len(), "the pipe takes all bytes at once");
            }
        }

        /// Closes the writing end: what is left is read, then the end of the file.
        pub(crate) fn close(&mut self) {
            self.writing = None;
        }
    }

    /// A notifier whose fd is a pipe, telling a change when it is readable and `changed` holds.
    #[derive(Debug)]
    struct PipeNotifier {
        /// The notifier's pipe.
        pipe: Pipe,
        /// Whether a readable fd means a change.
        changed: AtomicBool,
    }

    impl UniversalNotifier for PipeNotifier {
        fn post_notification(&self) {
            self.pipe.write(b"!");
        }

        fn notification_fd(&self) -> Option<RawFd> {
            Some(self.pipe.fd())
        }

        fn notification_fd_became_readable(&self, fd: RawFd) -> bool {
            let mut byte = [0_u8];
            assert_eq!(fd, self.pipe.fd(), "the notifier's own descriptor");
            assert_eq!(
                nix::unistd::read(&self.pipe.reading, &mut byte),
                Ok(1),
                "a notification waits"
            );
            self.changed.load(Ordering::Relaxed)
        }
    }

    /// A queue reading its bytes from a pipe, recording what its override points were told.
    pub(crate) struct PipeQueue {
        /// The queue's data.
        pub(crate) data: InputData,
        /// The pipe the bytes come from.
        pub(crate) pipe: Pipe,
        /// The I/O port, if the test gave one.
        ioport: Option<Pipe>,
        /// The universal variable notifier.
        notifier: &'static dyn UniversalNotifier,
        /// What the override points were told, in order.
        told: Vec<&'static str>,
        /// The bind mode.
        pub(crate) bind_mode: WString,
        /// An event the queue is given when it is about to wait, once.
        inject: Option<CharEvent>,
    }

    impl PipeQueue {
        /// A queue reading `bytes`, then waiting for more.
        pub(crate) fn reading(bytes: &[u8]) -> Self {
            let pipe = Pipe::holding(bytes);
            Self {
                data: InputData::new(pipe.fd(), Some(WAIT)),
                pipe,
                ioport: None,
                notifier: &NullNotifier,
                told: Vec::new(),
                bind_mode: L!("default").to_owned(),
                inject: None,
            }
        }

        /// The events queued, front first, the queue left empty.
        pub(crate) fn queued(&mut self) -> Vec<CharEvent> {
            self.data.queue.drain(..).collect()
        }
    }

    impl InputEventQueuer for PipeQueue {
        fn get_input_data(&self) -> &InputData {
            &self.data
        }

        fn get_input_data_mut(&mut self) -> &mut InputData {
            &mut self.data
        }

        fn get_ioport_fd(&self) -> RawFd {
            self.ioport.as_ref().map_or(-1, Pipe::fd)
        }

        fn notifier(&self) -> &'static dyn UniversalNotifier {
            self.notifier
        }

        fn prepare_to_select(&mut self) {
            if let Some(event) = self.inject.take() {
                self.push_back(event);
            }
        }

        fn select_interrupted(&mut self) {
            self.told.push("interrupted");
            self.push_back(CharEvent::from_check_exit());
        }

        fn uvar_change_notified(&mut self) {
            self.told.push("uvar");
        }

        fn ioport_notified(&mut self) {
            self.told.push("ioport");
            self.ioport = None;
        }

        fn get_bind_mode(&self) -> WString {
            self.bind_mode.clone()
        }
    }

    /// The events a queue reads from `bytes` to their end, front first.
    pub(crate) fn events_of(bytes: &[u8]) -> Vec<CharEvent> {
        let mut queue = PipeQueue::reading(bytes);
        queue.pipe.close();
        std::iter::from_fn(|| match queue.readch() {
            CharEvent::Implicit(ImplicitEvent::Eof) => None,
            event => Some(event),
        })
        .collect()
    }

    /// The code points of the keys a queue holds, front first.
    fn chars(queue: &mut impl InputEventQueuer) -> Vec<char> {
        std::iter::from_fn(|| queue.try_pop())
            .map(|event| event.get_char())
            .collect()
    }

    mod queueing {
        use super::{
            CharEvent, CursorPositionQuery, CursorPositionQueryReason, ImplicitEvent,
            InputEventQueue, InputEventQueuer as _, KeyEvent, L, QueryResultEvent, ReadlineCmd,
            RecurrentQuery, TerminalQuery, chars, is_event_blocked_when_querying, stop_query,
        };

        /// Verifies: REQ-SHELL-262. Technique: state-transition. Oracle: specification.
        #[test]
        fn events_pushed_in_front_come_before_those_pushed_behind() {
            let mut queue = InputEventQueue::new(0, None);
            queue.push_front(CharEvent::from_char('a'));
            queue.push_front(CharEvent::from_char('b'));
            queue.push_back(CharEvent::from_char('c'));
            queue
                .get_input_data_mut()
                .queue_char(CharEvent::from_char('d'));
            assert_eq!(chars(&mut queue), ['b', 'a', 'c', 'd']);
        }

        /// Verifies: REQ-SHELL-262. Technique: state-transition. Oracle: specification.
        #[test]
        fn interruptions_are_promoted_in_front_of_keys_in_their_order() {
            let mut queue = InputEventQueue::new(0, None);
            queue.push_back(CharEvent::from_char('a'));
            queue.push_back(CharEvent::Implicit(ImplicitEvent::Eof));
            queue.push_back(CharEvent::from_readline(ReadlineCmd::Undo, vec![]));
            queue.push_back(CharEvent::from_readline(ReadlineCmd::Redo, vec![]));
            queue.push_back(CharEvent::from_char('b'));
            queue.promote_interruptions_to_front();
            let popped: Vec<CharEvent> = std::iter::from_fn(|| queue.try_pop()).collect();
            assert_eq!(popped[0].get_readline(), Some(ReadlineCmd::Undo));
            assert_eq!(popped[1].get_readline(), Some(ReadlineCmd::Redo));
            assert_eq!(popped[2].get_readline(), None);
            assert_eq!(popped[2].get_char(), 'a');
            assert_eq!(popped[3], CharEvent::Implicit(ImplicitEvent::Eof));
            assert_eq!(popped[4].get_char(), 'b');
            assert!(!queue.has_lookahead());

            queue.push_back(CharEvent::from_char('e'));
            queue.promote_interruptions_to_front();
            queue.push_back(CharEvent::Command(L!("true").to_owned()));
            queue.promote_interruptions_to_front();
            assert_eq!(
                queue
                    .try_pop()
                    .and_then(|event| event.get_command().map(ToOwned::to_owned)),
                Some(L!("true").to_owned())
            );
            assert_eq!(chars(&mut queue), ['e']);
        }

        /// Verifies: REQ-SHELL-262. Technique: state-transition. Oracle: specification.
        #[test]
        fn events_inserted_in_front_keep_their_order() {
            let mut queue = InputEventQueue::new(0, None);
            queue.push_back(CharEvent::from_char('a'));
            queue.insert_front(['A', 'B', 'C'].map(CharEvent::from_char));
            queue.push_back(CharEvent::from_char('b'));
            assert_eq!(chars(&mut queue), ['A', 'B', 'C', 'a', 'b']);
        }

        /// Verifies: REQ-SHELL-262. Technique: state-transition. Oracle: specification.
        #[test]
        fn leading_readline_events_and_commands_are_dropped_up_to_the_first_key() {
            let mut queue = InputEventQueue::new(0, None);
            queue.push_back(CharEvent::from_readline(ReadlineCmd::Undo, vec![]));
            queue.push_back(CharEvent::Command(L!("echo").to_owned()));
            queue.push_back(CharEvent::from_char('a'));
            queue.push_back(CharEvent::from_readline(ReadlineCmd::Redo, vec![]));
            queue.drop_leading_readline_events();
            assert_eq!(queue.try_pop().map(|event| event.get_char()), Some('a'));
            queue.drop_leading_readline_events();
            assert!(queue.try_pop().is_none());
        }

        /// Verifies: REQ-SHELL-262. Technique: decision-table. Oracle: specification.
        #[test]
        fn a_waited_for_query_holds_back_everything_that_runs_code() {
            let blocked = [
                CharEvent::from_char('a'),
                CharEvent::from_readline(ReadlineCmd::Undo, vec![]),
                CharEvent::Command(L!("echo").to_owned()),
                CharEvent::Implicit(ImplicitEvent::FocusIn),
            ];
            let passing = [
                CharEvent::QueryResult(QueryResultEvent::Timeout),
                CharEvent::Implicit(ImplicitEvent::CheckExit),
                CharEvent::Implicit(ImplicitEvent::Eof),
            ];
            assert!(blocked.iter().all(is_event_blocked_when_querying));
            assert!(!passing.iter().any(is_event_blocked_when_querying));

            let mut queue = InputEventQueue::new(0, None);
            *queue.blocking_query_mut() = Some(TerminalQuery::Initial);
            assert!(queue.try_pop().is_none(), "an empty queue gives nothing");
            queue.push_back(CharEvent::from_char('a'));
            assert!(queue.try_pop().is_none(), "the key waits for the answer");
            queue.push_front(CharEvent::QueryResult(QueryResultEvent::Timeout));
            assert_eq!(
                queue.try_pop(),
                Some(CharEvent::QueryResult(QueryResultEvent::Timeout))
            );
            assert!(stop_query(queue.blocking_query_mut()));
            assert!(!stop_query(queue.blocking_query_mut()));
            assert_eq!(chars(&mut queue), ['a']);
        }

        /// Verifies: REQ-SHELL-262. Technique: state-transition. Oracle: specification.
        #[test]
        fn the_interrupt_key_is_queued_or_ends_the_waited_for_query() {
            let mut queue = InputEventQueue::new(0, None);
            queue.enqueue_interrupt(0);
            assert!(!queue.has_lookahead(), "no interrupt key is set");
            queue.enqueue_interrupt(3);
            assert_eq!(
                queue.try_pop(),
                Some(CharEvent::from_key(KeyEvent::from_single_byte(3)))
            );

            *queue.blocking_query_mut() = Some(TerminalQuery::Recurrent(RecurrentQuery::default()));
            queue.push_back(CharEvent::from_char('a'));
            queue.enqueue_interrupt(3);
            assert!(!queue.is_blocked_querying());
            assert_eq!(
                queue.try_pop(),
                Some(CharEvent::QueryResult(QueryResultEvent::Interrupted))
            );
            assert!(queue.try_pop().is_none(), "the held key is dropped");

            // The Shell's terminal modes are zero in tests: no interrupt key.
            queue.enqueue_interrupt_key();
            assert!(!queue.has_lookahead());
        }

        /// Verifies: REQ-SHELL-118. Technique: state-transition. Oracle: specification.
        #[test]
        fn a_paste_keeps_its_bytes_and_the_function_status_is_kept() {
            let mut queue = InputEventQueue::new(0, None);
            queue.paste_push_char(b'x');
            assert!(!queue.paste_is_buffering(), "no paste to keep the byte in");
            queue.paste_start_buffering();
            queue.paste_push_char(b'x');
            assert_eq!(
                queue.get_input_data().paste_buffer.as_deref(),
                Some(&b"x"[..])
            );
            queue.paste_commit();
            assert!(!queue.paste_is_buffering());

            assert!(!queue.function_status());
            queue.get_input_data_mut().function_set_status(true);
            assert!(queue.function_status());
            assert_eq!(queue.get_bind_mode(), L!("default"));
            assert_eq!(queue.get_ioport_fd(), -1);
        }

        /// Verifies: REQ-SHELL-262. Technique: partition. Oracle: specification.
        #[test]
        fn a_cursor_position_query_starts_unanswered() {
            let query = CursorPositionQuery::new(CursorPositionQueryReason::NewPrompt);
            assert_eq!(query.result, None);
            assert_eq!(query.reason, CursorPositionQueryReason::NewPrompt);
        }
    }

    mod keys {
        use super::{CharEvent, Key, KeyEvent, Modifiers, key};

        /// The text a key inserts, as a string.
        fn text(event: KeyEvent) -> Option<String> {
            event.text_to_insert().map(String::from_iter)
        }

        /// Verifies: REQ-SHELL-114. Technique: partition. Oracle: specification.
        #[test]
        fn a_key_inserts_its_text_or_its_code_points_character() {
            let none = Modifiers::default();
            assert_eq!(text(KeyEvent::new(none, 'a')).as_deref(), Some("a"));
            assert_eq!(text(KeyEvent::from_raw(key::SPACE)).as_deref(), Some(" "));
            assert_eq!(text(KeyEvent::from_raw(key::ENTER)).as_deref(), Some("\n"));
            assert_eq!(text(KeyEvent::from_raw(key::TAB)).as_deref(), Some("\t"));
            assert_eq!(
                text(KeyEvent::from_raw(key::UP)),
                None,
                "a named key has no text"
            );
            assert_eq!(text(KeyEvent::new(none, '\x1b')), None);
            assert_eq!(text(KeyEvent::new(Modifiers::CTRL, 'a')), None);

            let composed =
                KeyEvent::new_with(none, true, 'a', None, None, ['a', '\u{301}', '\0', '\0']);
            assert_eq!(text(composed).as_deref(), Some("a\u{301}"));

            let shifted =
                KeyEvent::new_with(Modifiers::SHIFT, true, 'a', Some('A'), None, ['\0'; 4]);
            assert_eq!(shifted.codepoint_text(), Some('A'));
            let unshifted = KeyEvent::new_with(Modifiers::SHIFT, true, 'a', None, None, ['\0'; 4]);
            assert_eq!(unshifted.codepoint_text(), None);
        }

        /// Verifies: REQ-SHELL-114. Technique: decision-table. Oracle: specification.
        #[test]
        fn the_base_layout_key_counts_for_modified_keys_only() {
            let ctrl = KeyEvent::new_with(Modifiers::CTRL, true, 'c', None, Some('w'), ['\0'; 4]);
            assert_eq!(ctrl.base_layout_codepoint(), Some('w'));
            let plain =
                KeyEvent::new_with(Modifiers::default(), true, 'c', None, Some('w'), ['\0'; 4]);
            assert_eq!(plain.base_layout_codepoint(), None);
            assert_eq!(
                KeyEvent::new(Modifiers::CTRL, 'c').base_layout_codepoint(),
                None
            );

            let mut event = KeyEvent::from(Key::from_raw('x'));
            event.modifiers.alt = true;
            assert_eq!(event.key, Key::new(Modifiers::ALT, 'x'));
            assert!(!event.explicit_modifiers);
            assert!(CharEvent::from_key(event).is_char());
            let mut exit = CharEvent::from_check_exit();
            assert!(exit.get_key().is_none());
            assert!(exit.get_command().is_none());
            assert!(exit.get_key_mut().is_none());
        }
    }

    mod delays {
        use super::{
            AtomicU64, CharEvent, EnvMode, EnvSetMode, EnvStack, EnvStackSetResult,
            InputEventQueuer as _, L, Ordering, PipeQueue, WAIT_ON_ESCAPE_DEFAULT,
            WAIT_ON_ESCAPE_MS, WAIT_ON_SEQUENCE_KEY_INFINITE, WAIT_ON_SEQUENCE_KEY_MS, WString,
            read_delay, serial, test_init, update_delay, update_wait_on_escape_ms,
            update_wait_on_sequence_key_ms,
        };

        /// Verifies: REQ-SHELL-122. Technique: boundary. Oracle: specification.
        #[test]
        fn delays_are_read_from_10_to_4999_milliseconds() {
            for (text, delay) in [
                ("9", None),
                ("10", Some(10)),
                ("4999", Some(4999)),
                ("5000", None),
                ("-20", None),
                ("ten", None),
            ] {
                assert_eq!(read_delay(&WString::from_str(text)), delay, "{text}");
            }
        }

        /// Verifies: REQ-SHELL-122. Technique: state-transition. Oracle: specification.
        #[test]
        fn a_delay_variable_sets_resets_or_keeps_the_delay() {
            let _serial = serial();
            test_init();
            let vars = EnvStack::new();
            let delay = AtomicU64::new(7);
            let name = L!("aoshm6_test_delay");
            let global = EnvSetMode::new(EnvMode::GLOBAL, false);
            update_delay(&vars, name, &delay, 99);
            assert_eq!(delay.load(Ordering::Relaxed), 99, "unset: the default");
            assert_eq!(
                vars.set_one(name, global, L!("250").to_owned()),
                EnvStackSetResult::Ok
            );
            update_delay(&vars, name, &delay, 99);
            assert_eq!(delay.load(Ordering::Relaxed), 250);
            assert_eq!(
                vars.set_one(name, global, L!("3").to_owned()),
                EnvStackSetResult::Ok
            );
            update_delay(&vars, name, &delay, 99);
            assert_eq!(delay.load(Ordering::Relaxed), 250, "refused: kept");

            update_wait_on_escape_ms(&vars);
            update_wait_on_sequence_key_ms(&vars);
            assert_eq!(
                WAIT_ON_ESCAPE_MS.load(Ordering::Relaxed),
                WAIT_ON_ESCAPE_DEFAULT
            );
            assert_eq!(
                WAIT_ON_SEQUENCE_KEY_MS.load(Ordering::Relaxed),
                WAIT_ON_SEQUENCE_KEY_INFINITE
            );
        }

        /// Verifies: REQ-SHELL-122. Technique: state-transition. Oracle: specification.
        #[test]
        fn timed_reads_wait_for_the_sequence_key_delay_or_for_ever() {
            let _serial = serial();
            let char_of = |event: Option<CharEvent>| event.map(|event| event.get_char());
            let mut queue = PipeQueue::reading(b"ab");
            assert_eq!(char_of(queue.readch_timed_sequence_key()), Some('a'));
            WAIT_ON_SEQUENCE_KEY_MS.store(10, Ordering::Relaxed);
            let read = queue.readch_timed_sequence_key();
            let missing = queue.readch_timed_sequence_key();
            WAIT_ON_SEQUENCE_KEY_MS.store(WAIT_ON_SEQUENCE_KEY_INFINITE, Ordering::Relaxed);
            assert_eq!(char_of(read), Some('b'));
            assert_eq!(missing, None, "nothing came within the delay");
            queue.push_back(CharEvent::from_char('c'));
            assert_eq!(char_of(queue.readch_timed_esc()), Some('c'));
            assert_eq!(queue.readch_timed_esc(), None);
        }
    }

    mod waiting {
        use super::{
            AtomicBool, CharEvent, ClockId, Errno, Expiration, FeatureFlag, ImplicitEvent,
            InputEventQueue, InputEventQueuer as _, InputEventTrigger, LONG_READ_TIMEOUT,
            NullNotifier, Ordering, Pipe, PipeNotifier, PipeQueue, QueryResultEvent, SigEvent,
            SigevNotify, Signal, TerminalQuery, TimeSpec, Timeout, Timer, TimerSetTimeFlags,
            UniversalNotifier as _, WAIT, WAIT_ON_ESCAPE_DEFAULT, check_fd_readable, failed_wait,
            gettid, next_input_event, readb, sequence_byte_wait, serial, signal_reset_handlers,
            signal_safe_reader_handle_sigint, signal_set_handlers, test_init,
            with_overridden_feature,
        };

        /// Verifies: REQ-SHELL-263. Technique: state-transition. Oracle: specification.
        #[test]
        fn bytes_then_the_closed_terminal_are_read_as_keys_then_the_end() {
            let mut pipe = Pipe::holding(b"x");
            pipe.close();
            pipe.write(b"y");
            assert_eq!(
                next_input_event(pipe.fd(), -1, Timeout::Forever, &NullNotifier),
                InputEventTrigger::Byte(b'x')
            );
            assert_eq!(
                next_input_event(pipe.fd(), -1, Timeout::Forever, &NullNotifier),
                InputEventTrigger::Eof
            );
            assert_eq!(readb(pipe.fd()), None);

            let mut queue = InputEventQueue::new(pipe.fd(), None);
            assert_eq!(queue.readch(), CharEvent::Implicit(ImplicitEvent::Eof));
        }

        /// Verifies: REQ-SHELL-263. Technique: state-transition. Oracle: specification.
        #[test]
        fn a_query_without_an_answer_ends_at_its_timeout() {
            let pipe = Pipe::holding(b"");
            assert_eq!(
                next_input_event(pipe.fd(), -1, Timeout::Duration(WAIT), &NullNotifier),
                InputEventTrigger::TimeoutElapsed
            );
            let mut queue = PipeQueue::reading(b"");
            *queue.blocking_query_mut() = Some(TerminalQuery::Initial);
            assert_eq!(
                queue.readch(),
                CharEvent::QueryResult(QueryResultEvent::Timeout)
            );
            // What the queue is given as it is about to wait comes first.
            queue.inject = Some(CharEvent::from_check_exit());
            assert_eq!(queue.readch(), CharEvent::from_check_exit());
            // A notifier that tells no change is waited past.
            let notifier = PipeNotifier {
                pipe: Pipe::holding(b"!"),
                changed: AtomicBool::new(false),
            };
            assert_eq!(
                next_input_event(pipe.fd(), -1, Timeout::Duration(WAIT), &notifier),
                InputEventTrigger::TimeoutElapsed
            );
        }

        /// Verifies: REQ-SHELL-263. Technique: decision-table. Oracle: specification.
        #[test]
        fn the_notifier_comes_first_then_the_terminal_then_the_io_port() {
            let notifier: &'static PipeNotifier = Box::leak(Box::new(PipeNotifier {
                pipe: Pipe::holding(b""),
                changed: AtomicBool::new(false),
            }));
            let mut queue = PipeQueue::reading(b"");
            queue.notifier = notifier;
            queue.ioport = Some(Pipe::holding(b"!"));
            notifier.post_notification();
            notifier.post_notification();
            queue.pipe.write(b"k");
            // A readable notifier without a change is passed over; the key comes first.
            assert_eq!(queue.readch().get_char(), 'k');
            notifier.changed.store(true, Ordering::Relaxed);
            queue.pipe.write(b"l");
            assert_eq!(queue.readch().get_char(), 'l');
            assert_eq!(queue.told, ["uvar"]);
            // With nothing else to read, the I/O port is served; then the query times out.
            *queue.blocking_query_mut() = Some(TerminalQuery::Initial);
            assert_eq!(
                queue.readch(),
                CharEvent::QueryResult(QueryResultEvent::Timeout)
            );
            assert_eq!(queue.told, ["uvar", "ioport"]);
        }

        /// Verifies: REQ-SHELL-263. Technique: decision-table. Oracle: specification.
        #[test]
        fn a_failed_wait_is_a_signal_or_a_closed_terminal() {
            assert_eq!(failed_wait(Errno::EINTR), InputEventTrigger::Interrupted);
            assert_eq!(failed_wait(Errno::EAGAIN), InputEventTrigger::Interrupted);
            assert_eq!(failed_wait(Errno::EBADF), InputEventTrigger::Eof);
        }

        /// Verifies: REQ-SHELL-263. Technique: state-transition. Oracle: specification.
        #[test]
        fn a_signal_interrupts_the_wait_for_input() {
            /// Sets the signals' handlers back to the defaults the tests run with.
            struct Restore;
            impl Drop for Restore {
                fn drop(&mut self) {
                    signal_reset_handlers();
                }
            }
            let _serial = serial();
            test_init();
            let _restore = Restore;
            signal_set_handlers(false);
            let mut timer = Timer::new(
                ClockId::CLOCK_MONOTONIC,
                SigEvent::new(SigevNotify::SigevThreadId {
                    signal: Signal::SIGCHLD,
                    thread_id: gettid().as_raw(),
                    si_value: 0,
                }),
            )
            .expect("a timer is made");
            timer
                .set(
                    Expiration::Interval(TimeSpec::from_duration(WAIT)),
                    TimerSetTimeFlags::empty(),
                )
                .expect("the timer is set");
            let mut queue = PipeQueue::reading(b"");
            let event = queue.readch();
            drop(timer);
            assert_eq!(event, CharEvent::from_check_exit());
            assert_eq!(queue.told, ["interrupted"]);
        }

        /// Verifies: REQ-SHELL-263. Technique: state-transition. Oracle: specification.
        #[test]
        fn the_interrupt_flag_asks_a_plain_queue_for_the_interrupt_key() {
            let _serial = serial();
            let mut queue = InputEventQueue::new(-1, None);
            queue.select_interrupted();
            signal_safe_reader_handle_sigint();
            queue.select_interrupted();
            // The Shell's terminal modes are zero in tests: no interrupt key to queue.
            assert!(!queue.has_lookahead());
            queue.prepare_to_select();
            queue.uvar_change_notified();
            queue.ioport_notified();
            assert!(
                !queue.has_lookahead(),
                "the plain queue's override points do nothing"
            );
        }

        /// Verifies: REQ-SHELL-263. Technique: boundary. Oracle: specification.
        #[test]
        fn a_descriptor_is_readable_only_once_bytes_wait_in_it() {
            let pipe = Pipe::holding(b"");
            assert!(!check_fd_readable(pipe.fd(), WAIT));
            pipe.write(b"z");
            assert!(check_fd_readable(pipe.fd(), WAIT));
            assert!(!check_fd_readable(-1, WAIT));
        }

        /// Verifies: REQ-SHELL-115. Technique: state-transition. Oracle: specification.
        #[test]
        fn a_sequence_byte_that_does_not_come_ends_the_sequence() {
            let mut queue = PipeQueue::reading(b"[");
            let mut buffer = b"\x1b".to_vec();
            assert_eq!(queue.read_sequence_byte(&mut buffer), Some(b'['));
            assert_eq!(queue.read_sequence_byte(&mut buffer), None);
            assert_eq!(buffer, b"\x1b[");
            assert_eq!(
                queue.read_sequence_byte_within(&mut buffer, WAIT, true),
                None
            );
            with_overridden_feature(FeatureFlag::OmitTermWorkarounds, true, || {
                queue.pipe.write(b"A");
                assert_eq!(queue.read_sequence_byte(&mut buffer), Some(b'A'));
            });
            queue.pipe.close();
            assert_eq!(queue.read_sequence_byte(&mut buffer), None, "closed");
            assert_eq!(buffer, b"\x1b[A");
            assert_eq!(queue.queued(), []);
        }

        /// Verifies: REQ-SHELL-115. Technique: decision-table. Oracle: specification.
        #[test]
        fn a_sequence_byte_is_waited_for_by_trust_and_by_what_is_read() {
            assert_eq!(sequence_byte_wait(true, false), LONG_READ_TIMEOUT);
            assert_eq!(sequence_byte_wait(true, true), LONG_READ_TIMEOUT);
            assert_eq!(sequence_byte_wait(false, true).as_millis(), 300);
            assert_eq!(
                sequence_byte_wait(false, false).as_millis(),
                u128::from(WAIT_ON_ESCAPE_DEFAULT)
            );
        }
    }

    mod logging {
        use std::os::fd::AsRawFd as _;

        use nix::fcntl::OFlag;

        use super::{
            CharEvent, ImplicitEvent, InputEventQueuer as _, KeyEvent, L, PipeQueue, TerminalQuery,
            WAIT, events_of, serial,
        };
        use crate::{
            flog::{activate_flog_categories_by_pattern, set_flog_file_fd},
            input::{InputEventQueuerExt as _, KeyNameStyle, bindings},
            key::{self, Key, canonicalize_raw_escapes},
            terminal::{Outputter, TerminalCommand},
        };

        /// The bind mode of this test's bindings.
        const MODE: &str = "aoshm6-log-mode";

        /// Sends the reader's log back to standard error and switches it off, however the test
        /// ends.
        struct Restore;
        impl Drop for Restore {
            fn drop(&mut self) {
                activate_flog_categories_by_pattern(L!("-reader"));
                set_flog_file_fd(libc::STDERR_FILENO);
                bindings().clear(Some(L!("aoshm6-log-mode")), true);
            }
        }

        /// Binds the raw `keys` to `command` in this test's mode.
        fn bind(keys: &str, style: KeyNameStyle, command: &str) {
            let keys: Vec<Key> = keys.chars().map(Key::from_raw).collect();
            bindings().add(
                canonicalize_raw_escapes(keys),
                style,
                vec![command.into()],
                MODE.into(),
                None,
                true,
                None,
            );
        }

        /// Reads keys of `events` through the bindings of this test's mode, to their end.
        fn read_bound(events: Vec<CharEvent>) {
            let mut queue = PipeQueue::reading(b"");
            queue.pipe.close();
            queue.bind_mode = MODE.into();
            queue.insert_front(events);
            while queue.read_char() != CharEvent::Implicit(ImplicitEvent::Eof) {}
        }

        /// The input's paths that log, each once.
        fn log_every_path() {
            events_of(b"\x1b[4294967296\x1bP>|aoshm6-test 1\x1b\\\x1b]11;#fff\x07\x1b[1;1R");
            events_of(b"\x1b]11;rgb:12/34\x07\x1b]52;c;?\x07");
            events_of(b"\x1bP0+r6869\x1b\\\x1bP1+r6869\x1b\\\x1bP1+r6869=6869\x1b\\\xff");
            events_of(b"\x1b[?62c\x1b[?997;1n\x1b[<0;1;1M");
            let mut queue = PipeQueue::reading(b"\x1b[");
            queue.readch_timed(WAIT);
            *queue.blocking_query_mut() = Some(TerminalQuery::Initial);
            queue.enqueue_event_interrupted_by(
                CharEvent::from_key(KeyEvent::from_single_byte(3)),
                3,
            );
            *queue.blocking_query_mut() = Some(TerminalQuery::Initial);
            queue.enqueue_interrupt(3);
            bind("\x1b[A", KeyNameStyle::RawEscapeSequence, "echo up");
            bind("\x1b", KeyNameStyle::RawEscapeSequence, "echo escape");
            bind("ab", KeyNameStyle::Normal, "echo ab");
            let sent = |key: char, seq: &str| {
                CharEvent::from_key_seq(KeyEvent::from(Key::from_raw(key)), seq.into())
            };
            read_bound(vec![
                sent(key::UP, "\x1b[A"),
                sent(key::DOWN, "\x1b[B"),
                sent('a', "a"),
                CharEvent::from_check_exit(),
                sent('b', "b"),
            ]);
            Outputter::new_buffering().write_command(TerminalCommand::ClearScreen);
        }

        /// Verifies: REQ-SHELL-264. Technique: partition. Oracle: observation.
        #[test]
        fn the_reader_category_logs_bytes_sequences_answers_refusals_and_bindings() {
            let _serial = serial();
            let (reading, writing) = nix::unistd::pipe2(OFlag::O_NONBLOCK).expect("a pipe");
            let restore = Restore;
            set_flog_file_fd(writing.as_raw_fd());
            activate_flog_categories_by_pattern(L!("reader"));
            log_every_path();
            drop(restore);
            drop(writing);
            let mut log = Vec::new();
            let mut chunk = [0_u8; 4096];
            while let Ok(count @ 1..) = nix::unistd::read(&reading, &mut chunk) {
                log.extend_from_slice(&chunk[..count]);
            }
            let log = String::from_utf8_lossy(&log);
            for said in [
                "reader: Read byte",
                "invalid escape sequence",
                "Received XTVERSION response: aoshm6-test 1",
                "Received background color",
                "Refusing the background colour answer: the colour has too few or too many channels: r g b",
                "Ignoring an OSC sequence other than the background colour's answer: \\e",
                "Received cursor position report",
                "Received XTGETTCAP failure response: hi",
                "Received XTGETTCAP response: hi=",
                "Illegal input encoding",
                "Incomplete escape sequence",
                "giving up waiting for response from terminal",
                "giving up on waiting for terminal response",
                "Read char",
                "Found binding",
                "matched char",
                "legacy binding matched prefix",
                "torn sequence",
                "no generic found",
                "Writing terminal command",
            ] {
                assert!(log.contains(said), "the log says {said:?}: {log}");
            }
        }
    }
}
