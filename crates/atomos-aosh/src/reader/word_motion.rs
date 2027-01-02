// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/reader/word_motion.rs`; its items documented and
//! its test split by concern, with tests of each motion added.
//!
//! Word motion: the state machines that decide, one character at a time, where a word, a big word
//! or a path component ends, so that the reader's word movement and word deletion commands and
//! the partial acceptance of an autosuggestion all stop at the same places.

use std::ops::ControlFlow;

use atomos_aosh_widestring::word_char::{WordCharClass, is_blank};

use crate::prelude::*;
use crate::reader::is_backslashed;
use crate::tokenizer::tok_is_string_character;

/// What a word movement counts as a word, which the readline command picks (word, big word or
/// path component).
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum MoveWordStyle {
    /// Stops at punctuation.
    Punctuation,
    /// Stops at path components.
    PathComponents,
    /// Stops at whitespace.
    Whitespace,
}

/// The direction of a word movement.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum MoveWordDir {
    /// Towards the start of the line.
    Left,
    /// Towards the end of the line.
    Right,
}

/// A state machine that is fed the characters of a word movement one by one and says where the
/// movement stops; the reader feeds it from the cursor on.
pub(super) struct MoveWordStateMachine {
    /// The direction the characters are fed in.
    direction: MoveWordDir,
    /// The state of the machine for the movement's style.
    state: MoveWordState,
}

/// The state of a word movement, one kind per style (and per direction for path components).
enum MoveWordState {
    SmallWord(State<SmallWordMovementState>),
    PathComponentBackward(State<PathComponentBackwardState>),
    PathComponentForward(State<PathComponentForwardState>),
    BigWord(State<BigWordMovementState>),
}

/// The state of one style's machine: before the first character, during the movement, or
/// stopped.
enum State<S: HasNextState> {
    /// No character was consumed yet.
    Initial,
    /// The movement goes on, with the style's own state.
    Live(S),
    /// The movement stopped.
    Final,
}

/// A state a machine can be fed a character in: every state but the final one.
enum NonFinalState<S> {
    /// No character was consumed yet.
    Initial,
    /// The movement goes on, with the style's own state.
    Live(S),
}

/// A style's state, which knows its next state after one more character.
trait HasNextState {
    /// Return the state after the character `c` at `index` of `text`, fed in `direction`.
    fn next_state(
        direction: MoveWordDir,
        state: NonFinalState<&Self>,
        text: &wstr,
        index: usize,
        c: char,
    ) -> State<Self>
    where
        Self: Sized;
}

impl MoveWordStateMachine {
    /// Create the state machine of a movement of `style` in `direction`, before its first
    /// character.
    pub(super) fn new(style: MoveWordStyle, direction: MoveWordDir) -> Self {
        use MoveWordState as MWS;
        use MoveWordStyle as Style;
        let state = match style {
            Style::Punctuation => MWS::SmallWord(State::Initial),
            Style::PathComponents => match direction {
                MoveWordDir::Left => MWS::PathComponentBackward(State::Initial),
                MoveWordDir::Right => MWS::PathComponentForward(State::Initial),
            },
            Style::Whitespace => MWS::BigWord(State::Initial),
        };
        Self { direction, state }
    }

    /// Feed the character at `index` of `text` to the machine, and return whether the movement
    /// goes on past it; `false` means the movement stops before this character.
    ///
    /// # Panics
    ///
    /// Panics when `index` is not within `text`, or when the machine is fed again after it
    /// returned `false`.
    pub(super) fn consume_char(&mut self, text: &wstr, index: usize) -> bool {
        use MoveWordState as MWS;
        let direction = self.direction;
        match &mut self.state {
            MWS::SmallWord(state) => Self::to_next_state(direction, state, text, index),
            MWS::PathComponentBackward(state) => Self::to_next_state(direction, state, text, index),
            MWS::PathComponentForward(state) => Self::to_next_state(direction, state, text, index),
            MWS::BigWord(state) => Self::to_next_state(direction, state, text, index),
        }
    }

    /// Move `state` on by the character at `index` of `text`, and return whether the movement
    /// goes on.
    fn to_next_state<MWS: HasNextState>(
        direction: MoveWordDir,
        state: &mut State<MWS>,
        text: &wstr,
        index: usize,
    ) -> bool {
        let input_state = match &*state {
            State::Initial => NonFinalState::Initial,
            State::Live(s) => NonFinalState::Live(s),
            State::Final => {
                unreachable!("a word movement is not fed after its machine said it stops")
            }
        };
        let c = text.as_char_slice()[index];
        *state = MWS::next_state(direction, input_state, text, index, c);
        !matches!(*state, State::Final)
    }
}

/// A word or big word movement's state, which is the class of the last character consumed.
trait WordMovementState: HasNextState {
    /// Create the state after a character of `char_class`.
    fn from_last_char_class(char_class: WordCharClass) -> Self;
    /// Return the class of the last character consumed.
    fn last_char_class(&self) -> WordCharClass;
}

/// The state of a word movement that stops at punctuation.
struct SmallWordMovementState {
    /// The class of the last character consumed.
    last_char_class: WordCharClass,
}
impl WordMovementState for SmallWordMovementState {
    fn from_last_char_class(last_char_class: WordCharClass) -> Self {
        Self { last_char_class }
    }
    fn last_char_class(&self) -> WordCharClass {
        self.last_char_class
    }
}
impl HasNextState for SmallWordMovementState {
    fn next_state(
        direction: MoveWordDir,
        state: NonFinalState<&Self>,
        _text: &wstr,
        _index: usize,
        c: char,
    ) -> State<Self> {
        let char_class = WordCharClass::from_char(c);
        next_word_movement_state(direction, &state, char_class)
    }
}

/// The state of a big word movement, which stops only at whitespace.
struct BigWordMovementState {
    /// The class of the last character consumed.
    last_char_class: WordCharClass,
}

/// Return the class of `c` for a big word movement: a newline, a blank, or else a word character,
/// so that the reader can classify characters the way the big word movement does.
pub(super) fn bigword_class(c: char) -> WordCharClass {
    if c == '\n' {
        WordCharClass::Newline
    } else if is_blank(c) {
        WordCharClass::Blank
    } else {
        WordCharClass::Word
    }
}
impl HasNextState for BigWordMovementState {
    fn next_state(
        direction: MoveWordDir,
        state: NonFinalState<&Self>,
        _text: &wstr,
        _index: usize,
        c: char,
    ) -> State<Self> {
        next_word_movement_state(direction, &state, bigword_class(c))
    }
}
impl WordMovementState for BigWordMovementState {
    fn from_last_char_class(last_char_class: WordCharClass) -> Self {
        Self { last_char_class }
    }
    fn last_char_class(&self) -> WordCharClass {
        self.last_char_class
    }
}

/// Return the state of a word or big word movement after a character of `char_class`.
fn next_word_movement_state<WMS: WordMovementState>(
    direction: MoveWordDir,
    state: &NonFinalState<&WMS>,
    char_class: WordCharClass,
) -> State<WMS> {
    let last_char_class_state = match state {
        NonFinalState::Initial => None,
        NonFinalState::Live(wms) => Some(wms.last_char_class()),
    };
    if consume_char_word_movement(direction, last_char_class_state, char_class).is_break() {
        return State::Final;
    }
    State::Live(WMS::from_last_char_class(char_class))
}

/// Decide whether a word or big word movement goes on past a character of `cur_class` after one
/// of `last_char_class` (`None` before the first character), breaking where it stops.
fn consume_char_word_movement(
    direction: MoveWordDir,
    last_char_class: Option<WordCharClass>,
    cur_class: WordCharClass,
) -> ControlFlow<()> {
    /// How the current character relates to the last one.
    enum Transition {
        Blank,
        Newline,
        SameClass,
        DifferentClass,
    }
    use Transition as T;
    let transition = if cur_class == WordCharClass::Blank {
        T::Blank
    } else if cur_class == WordCharClass::Newline {
        T::Newline
    } else if last_char_class == Some(cur_class) {
        T::SameClass
    } else {
        T::DifferentClass
    };

    let Some(last_char_class) = last_char_class else {
        return ControlFlow::Continue(());
    };
    if match direction {
        MoveWordDir::Left => match last_char_class {
            WordCharClass::Blank => false,
            WordCharClass::Newline => matches!(transition, T::Newline),
            _ => matches!(transition, T::Blank | T::Newline | T::DifferentClass),
        },
        MoveWordDir::Right => match last_char_class {
            WordCharClass::Blank => {
                matches!(transition, T::SameClass | T::DifferentClass)
            }
            WordCharClass::Newline => {
                matches!(transition, T::Newline | T::SameClass | T::DifferentClass)
            }
            _ => matches!(transition, T::DifferentClass),
        },
    } {
        ControlFlow::Break(())
    } else {
        ControlFlow::Continue(())
    }
}

/// The kind of a character in a path component movement.
///
/// A path component contains either
/// - [space +] end word
/// - punctuation + end word
/// - space + end punctuation
enum PathComponentTransition {
    /// An unescaped blank.
    Blank,
    /// A character of a path component, or an escaped one.
    PathComponent,
    /// Any other character.
    Punctuation,
}

/// Return the kind of the character `c` at `index` of `text` for a path component movement, or
/// break on an unescaped backslash, which the movement steps over without a change of state.
fn path_component_state_transition(
    text: &wstr,
    index: usize,
    c: char,
) -> ControlFlow<(), PathComponentTransition> {
    use PathComponentTransition as T;

    let escaped = is_backslashed(text, index);
    if c == '\\' && !escaped {
        return ControlFlow::Break(());
    }

    ControlFlow::Continue(if is_blank(c) && !escaped {
        T::Blank
    } else if escaped || is_path_component_character(c) {
        T::PathComponent
    } else {
        T::Punctuation
    })
}

/// Return whether `c` belongs to a path component: a string character that separates no path,
/// brace, assignment, quote or host part.
fn is_path_component_character(c: char) -> bool {
    tok_is_string_character(c, None) && !L!("/={,}'\":@#").as_char_slice().contains(&c)
}

/// The state of a forward path component movement: the kind of the component it is in.
#[derive(Clone, Copy)]
enum PathComponentForwardState {
    PathComponent,
    Punctuation,
    Blank,
}
impl HasNextState for PathComponentForwardState {
    fn next_state(
        _direction: MoveWordDir,
        state: NonFinalState<&Self>,
        text: &wstr,
        index: usize,
        c: char,
    ) -> State<Self> {
        use {NonFinalState as NFS, PathComponentForwardState as S, PathComponentTransition as T};

        // Forward path component movement: skip current homogeneous component, stop at next.
        // Each component type (word, slash, punctuation, whitespace) is a unit.

        let ControlFlow::Continue(transition) = path_component_state_transition(text, index, c)
        else {
            return match state {
                NFS::Initial => State::Initial,
                NFS::Live(s) => State::Live(*s),
            };
        };

        let final_state = State::Final;
        State::Live(match state {
            NFS::Initial | NFS::Live(S::PathComponent) => match transition {
                T::Blank => S::Blank,
                T::PathComponent => S::PathComponent,
                T::Punctuation => S::Punctuation,
            },
            NFS::Live(S::Punctuation) => match transition {
                T::Blank => S::Blank,
                T::PathComponent => return final_state,
                T::Punctuation => S::Punctuation,
            },
            NFS::Live(S::Blank) => match transition {
                T::Blank => S::Blank,
                T::PathComponent | T::Punctuation => return final_state,
            },
        })
    }
}

/// The state of a backward path component movement: what it has passed so far.
#[derive(Clone, Copy)]
enum PathComponentBackwardState {
    Punctuation,
    PathComponent,
    Space,
    EndPathComponent,
    EndPunctuation,
}
impl HasNextState for PathComponentBackwardState {
    fn next_state(
        _direction: MoveWordDir,
        state: NonFinalState<&Self>,
        text: &wstr,
        index: usize,
        c: char,
    ) -> State<Self> {
        use {NonFinalState as NFS, PathComponentBackwardState as S, PathComponentTransition as T};

        let ControlFlow::Continue(transition) = path_component_state_transition(text, index, c)
        else {
            return match state {
                NFS::Initial => State::Initial,
                NFS::Live(s) => State::Live(*s),
            };
        };

        let final_state = State::Final;

        State::Live(match state {
            NFS::Initial => match transition {
                T::Blank => S::Space,
                T::PathComponent => S::PathComponent,
                T::Punctuation => S::Punctuation,
            },
            NFS::Live(ls) => match ls {
                S::Punctuation => match transition {
                    T::Blank => return final_state,
                    T::PathComponent => S::EndPathComponent,
                    T::Punctuation => S::Punctuation,
                },
                S::PathComponent | S::EndPathComponent => match transition {
                    T::Blank | T::Punctuation => return final_state,
                    T::PathComponent => S::EndPathComponent,
                },
                S::Space => match transition {
                    T::Blank => S::Space,
                    T::PathComponent => S::PathComponent,
                    T::Punctuation => S::EndPunctuation,
                },
                S::EndPunctuation => match transition {
                    T::Blank | T::PathComponent => return final_state,
                    T::Punctuation => S::EndPunctuation,
                },
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::MoveWordDir::{self, Left, Right};
    use super::MoveWordStateMachine;
    use super::MoveWordStyle::{self, PathComponents, Punctuation, Whitespace};
    use crate::prelude::*;

    /// Cut the carets out of `line`, which mark the stops, and return the command, the stops in
    /// the order a movement in `direction` meets them, the index the movement starts at, and the
    /// index it ends at.
    fn setup(direction: MoveWordDir, line: &str) -> (WString, VecDeque<usize>, usize, usize) {
        let mut command = WString::new();
        let mut stops = VecDeque::new();

        // Carets represent stops and should be cut out of the command.
        for c in line.chars() {
            if c == '^' {
                if direction == MoveWordDir::Left {
                    stops.push_front(command.len());
                } else {
                    stops.push_back(command.len());
                }
            } else {
                command.push(c);
            }
        }
        stops.pop_back();

        let index = stops.pop_front().unwrap();
        let end = if direction == MoveWordDir::Left {
            0
        } else {
            command.len()
        };

        (command, stops, index, end)
    }

    /// Move through `line` in `direction` by `style`, and assert that the movement stops exactly
    /// at the carets.
    fn validate(direction: MoveWordDir, style: MoveWordStyle, line: &str) {
        let (command, mut stops, mut index, end) = setup(direction, line);
        assert!(!command.is_empty());
        let new_state_machine = || MoveWordStateMachine::new(style, direction);
        let mut state_machine = new_state_machine();
        while index != end {
            let word_index = if direction == MoveWordDir::Left {
                index - 1
            } else {
                index
            };
            let consumed = state_machine.consume_char(&command, word_index);
            if consumed {
                index = if direction == MoveWordDir::Left {
                    index - 1
                } else {
                    index + 1
                };
            } else {
                assert!(
                    !stops.is_empty(),
                    "unexpected stop at {index}. String: {command:?}"
                );
                let expected_index = stops.front().unwrap();
                assert_eq!(
                    index, *expected_index,
                    "Expected to stop={expected_index} but stopped at {index}. String: {command:?}"
                );
                stops.pop_front();
                state_machine = new_state_machine();
            }
        }
        assert!(
            stops.is_empty(),
            "expected to stop at {stops:?} but did not. String: {command:?}"
        );
    }

    /// Verifies: REQ-SHELL-269. Technique: partition, boundary. Oracle: specification.
    ///
    /// `backward-path-component` and `forward-path-component` stop at each path component,
    /// brace item, host part and escaped blank, in both directions.
    #[test]
    fn path_component_movements_stop_at_each_component() {
        validate(
            Left,
            PathComponents,
            "^echo ^/^foo/^bar{^aaa,^bbb,^ccc}^bak/^",
        );
        validate(Left, PathComponents, "^echo ^bak ^///^");
        validate(Left, PathComponents, "^aaa ^@ ^@^aaa^");
        validate(Left, PathComponents, "^aaa ^a ^@^aaa^");
        validate(Left, PathComponents, "^aaa ^@@@ ^@@^aa^");
        validate(Left, PathComponents, "^aa^@@  ^aa@@^a^");
        validate(Left, PathComponents, r#"^a\  ^b\ c/^d"^e\ f"^g"#);
        validate(Left, PathComponents, r#"^a\  ^b\ c/^d"^e\\\ f"^g"#);
        validate(Left, PathComponents, r"^a\;b^");
        validate(Left, PathComponents, r#"^a\"bc^"#);

        validate(Right, PathComponents, "^/^foo/^bar/^baz/^");
        validate(Right, PathComponents, "^echo ^--foo ^--bar^");
        validate(Right, PathComponents, "^echo ^hi ^> ^/^dev/^null^");
        validate(Right, PathComponents, "^echo ^/^foo/^bar{^aaa,^ccc}^bak/^");
        validate(Right, PathComponents, "^echo ^bak ^///^");
        validate(Right, PathComponents, "^aaa ^@ ^@^aaa^");
        validate(Right, PathComponents, "^aa@@ ^aa@@^a^");
    }

    /// Verifies: REQ-SHELL-269. Technique: partition, boundary. Oracle: specification.
    ///
    /// Word motions stop where a run of alphanumeric characters meets a run of punctuation or
    /// a blank, in both directions.
    #[test]
    fn punctuation_movements_stop_at_word_and_punctuation_boundaries() {
        validate(Left, Punctuation, "^a ^bcd^");
        validate(Left, Punctuation, "^ab ^cd^e");
        validate(Left, Punctuation, "^ab ^c^de");
        validate(Left, Punctuation, "^ab ^cde^");
        validate(Right, Punctuation, "^a ^bcd^");
        validate(Right, Punctuation, "a^b ^cde^");
        validate(Right, Punctuation, "ab^ ^cde^");
        validate(Right, Punctuation, "^ab ^cde^");

        validate(Left, Punctuation, "^echo ^hello^_^world^.^txt^");
        validate(Right, Punctuation, "^echo ^hello^_^world^.^txt^");

        validate(Left, Punctuation, "^echo ^foo^__^foo^_^foo^//    ^");
        validate(Right, Punctuation, "^echo ^foo^__^foo^_^foo^//^");

        validate(Right, Punctuation, "^ab^&^cd ^& ^e ^f^&^");
        validate(Left, Punctuation, "^ab^&^cd ^& ^e ^f^&^");

        validate(Right, Punctuation, "^a^-^a^-^a^");
        validate(Right, Punctuation, "^aa^-^aa^-^aa^");
    }

    /// Verifies: REQ-SHELL-269. Technique: partition, boundary. Oracle: specification.
    ///
    /// Bigword motions treat a run of non-blank characters as one word and stop only at
    /// blanks.
    #[test]
    fn whitespace_movements_stop_only_at_blanks() {
        validate(Left, Whitespace, "^a ^bcd^");
        validate(Left, Whitespace, "^ab ^cd^e");
        validate(Left, Whitespace, "^ab ^c^de");
        validate(Left, Whitespace, "^ab ^cde^");
        validate(Right, Whitespace, "^a ^bcd^");
        validate(Right, Whitespace, "a^b ^cde^");
        validate(Right, Whitespace, "ab^ ^cde^");
        validate(Right, Whitespace, "^ab ^cde^");
    }

    /// Verifies: REQ-SHELL-269. Technique: boundary. Oracle: specification.
    ///
    /// Word and bigword motions stop at a newline, an empty line being a stop of its own, and
    /// pass blanks around a newline.
    #[test]
    fn word_movements_stop_at_newlines() {
        validate(Right, Punctuation, "^a \n ^bcd^");
        validate(Left, Punctuation, "^a \n ^bcd^");
        validate(Right, Whitespace, "^a \n ^bcd^");
        validate(Left, Whitespace, "^a \n ^bcd^");

        validate(Right, Punctuation, "^a\n^\n^b^-^cd^");
        validate(Left, Punctuation, "^a\n^\n^b^_^cd^");
        validate(Right, Whitespace, "^a\n^\n^b_cd^");
        validate(Left, Whitespace, "^a\n^\n^b_cd^");

        validate(Right, Punctuation, "^a \n  \n \n^\n ^bcd^");
        validate(Left, Punctuation, "^a \n  \n \n^\n ^bcd^");
        validate(Right, Whitespace, "^a \n  \n \n^\n ^bcd^");
        validate(Left, Whitespace, "^a \n  \n \n^\n ^bcd^");
    }

    /// Verifies: REQ-SHELL-269. Technique: partition. Oracle: specification.
    ///
    /// Word motions divide words like vim's (as `bind` documents): letters with accents are
    /// alphanumeric, and a change of script is a stop; bigword motions stop only at blanks.
    #[test]
    fn non_ascii_text_stops_word_movements_at_script_and_blank_boundaries() {
        // U+4E2D and U+6587 are CJK unified ideographs, U+3042, U+3044 and U+3046 are the
        // HIRAGANA LETTERs A, I and U, and U+6F22 and U+5B57 are CJK unified ideographs.
        validate(
            Right,
            Punctuation,
            "^hello ^\u{4e2d}^@^\u{6587}^\u{3042}\u{3044}\u{3046}^\u{6f22}\u{5b57}^",
        );
        validate(
            Left,
            Punctuation,
            "^hello ^\u{4e2d}^@^\u{6587}^\u{3042}\u{3044}\u{3046}^\u{6f22}\u{5b57}^",
        );
        validate(
            Right,
            Whitespace,
            "^hello ^\u{4e2d}\u{6587}\u{3042}\u{3044}\u{3046}\u{6f22}\u{5b57}^",
        );
        validate(
            Left,
            Whitespace,
            "^hello ^\u{4e2d}\u{6587}\u{3042}\u{3044}\u{3046}\u{6f22}\u{5b57}^",
        );

        // U+00E9 is LATIN SMALL LETTER E WITH ACUTE and U+00EF is LATIN SMALL LETTER I WITH
        // DIAERESIS: the words read "cafe" and "naive" with these letters.
        validate(Right, Punctuation, "^caf\u{e9} ^na\u{ef}ve^");
        validate(Left, Punctuation, "^caf\u{e9} ^na\u{ef}ve^");
    }

    /// Verifies: REQ-SHELL-269. Technique: exhaustive. Oracle: specification.
    ///
    /// A path component ends at each documented separator (``/={,}'":@;<>&``, a vertical
    /// bar, a space, a newline or a tab) in both directions, and other characters belong to
    /// the component.
    #[test]
    fn path_components_end_at_each_documented_separator() {
        let separators = [
            '/', '=', '{', ',', '}', '\'', '"', ':', '@', ';', '<', '>', '&', '|', ' ', '\n', '\t',
        ];
        for separator in separators {
            let line = format!("^abc{separator}^def^");
            validate(Left, PathComponents, &line);
            validate(Right, PathComponents, &line);
        }
        for other in [
            '-', '.', '_', '~', '+', '%', '!', '*', '?', '[', ']', '(', ')', '$', '0',
        ] {
            let line = format!("^abc{other}def^");
            validate(Left, PathComponents, &line);
            validate(Right, PathComponents, &line);
        }
    }

    /// Verifies: REQ-SHELL-269. Technique: boundary, state-transition. Oracle: specification.
    ///
    /// A backslash makes the character after it part of the path component, at the start of
    /// a motion too, and a run of blanks is passed as one before the next component.
    #[test]
    fn path_component_motions_pass_escapes_and_runs_of_blanks() {
        validate(Right, PathComponents, r"^\a ^b^");
        validate(Right, PathComponents, r"^\ a/^b^");
        validate(Right, PathComponents, r"^a\ b/^c^");
        validate(Left, PathComponents, r"^a\^");
        validate(Left, PathComponents, r"^a/^b\^");
        validate(Right, PathComponents, "^a  ^b^");
        validate(Right, PathComponents, "^a \t ^b^");
        validate(Left, PathComponents, "^a  ^b^");
    }
}
