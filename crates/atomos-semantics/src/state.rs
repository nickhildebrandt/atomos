// SPDX-License-Identifier: Apache-2.0

//! What an element is at the moment, as a person sees it: its states, and
//! the set of them it is in.

use std::fmt;

/// A state an element is in, as a person sees it. An element not in a
/// state is in its opposite: not [`State::Checked`] is unchecked, not
/// [`State::Disabled`] is enabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum State {
    /// It has the keyboard's focus.
    Focused,
    /// It is checked, switched on or pressed in.
    Checked,
    /// It is selected among its siblings.
    Selected,
    /// What it opens is open: an expander row's content, a menu button's
    /// menu.
    Expanded,
    /// It takes no input.
    Disabled,
    /// It is being worked on and shows no final content yet.
    Busy,
    /// What a person gave it is not accepted.
    Invalid,
    /// It shows a value a person cannot change.
    ReadOnly,
}

impl State {
    /// Every state, in the order they are declared and a golden writes
    /// them.
    pub const ALL: [Self; 8] = [
        Self::Focused,
        Self::Checked,
        Self::Selected,
        Self::Expanded,
        Self::Disabled,
        Self::Busy,
        Self::Invalid,
        Self::ReadOnly,
    ];

    /// The word a golden writes the state with: its name, its words in
    /// lower case and joined by hyphens (`read-only`).
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Focused => "focused",
            Self::Checked => "checked",
            Self::Selected => "selected",
            Self::Expanded => "expanded",
            Self::Disabled => "disabled",
            Self::Busy => "busy",
            Self::Invalid => "invalid",
            Self::ReadOnly => "read-only",
        }
    }

    /// The state's bit in a [`States`].
    const fn bit(self) -> u8 {
        1 << self as u8
    }
}

// Every state has a bit of a `States`' byte.
const _: () = {
    let mut at = 0;
    while at < State::ALL.len() {
        assert!((State::ALL[at] as u32) < u8::BITS);
        at += 1;
    }
};

impl fmt::Display for State {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// The states an element is in: a set of [`State`]s, empty by default.
///
/// ```
/// use atomos_semantics::{State, States};
///
/// let states = States::default().with(State::Checked).with(State::Focused);
/// assert!(states.contains(State::Checked));
/// assert!(!states.contains(State::Disabled));
/// // Always in the order the states are declared, whatever order they were
/// // added in.
/// assert_eq!(states.iter().collect::<Vec<_>>(), [State::Focused, State::Checked]);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct States {
    /// One bit for each state the element is in, at [`State::bit`].
    bits: u8,
}

impl States {
    /// These states and `state`.
    #[must_use]
    pub const fn with(self, state: State) -> Self {
        Self {
            bits: self.bits | state.bit(),
        }
    }

    /// Whether `state` is one of these.
    #[must_use]
    pub const fn contains(self, state: State) -> bool {
        self.bits & state.bit() != 0
    }

    /// Whether the element is in no state.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.bits == 0
    }

    /// The states, in the order they are declared in.
    pub fn iter(self) -> impl Iterator<Item = State> {
        State::ALL
            .into_iter()
            .filter(move |&state| self.contains(state))
    }
}

impl FromIterator<State> for States {
    fn from_iter<I: IntoIterator<Item = State>>(states: I) -> Self {
        states.into_iter().fold(Self::default(), Self::with)
    }
}

#[cfg(test)]
mod tests {
    use super::{State, States};

    /// The place of `state` in [`State::ALL`]: a match the compiler holds
    /// to every variant, so that a state added to the enum is added to the
    /// list too.
    const fn place(state: State) -> usize {
        match state {
            State::Focused => 0,
            State::Checked => 1,
            State::Selected => 2,
            State::Expanded => 3,
            State::Disabled => 4,
            State::Busy => 5,
            State::Invalid => 6,
            State::ReadOnly => 7,
        }
    }

    /// Verifies: R11.5. Technique: exhaustive. Oracle: specification (the
    /// word is the variant's name in lower case, its words joined by
    /// hyphens, and the list is the declaration's order).
    #[test]
    fn every_state_is_written_as_its_name_in_hyphenated_lower_case() {
        let words: Vec<String> = State::ALL.iter().map(ToString::to_string).collect();
        assert_eq!(
            words,
            [
                "focused",
                "checked",
                "selected",
                "expanded",
                "disabled",
                "busy",
                "invalid",
                "read-only"
            ]
        );
        for (at, state) in State::ALL.into_iter().enumerate() {
            assert_eq!(place(state), at, "{state:?} stands at its place");
        }
        assert!(State::ALL.is_sorted(), "the list is in declaration order");
    }

    /// Verifies: R11.5. Technique: partition. Oracle: specification (the
    /// empty set, a set of one, the set of every state).
    #[test]
    fn a_set_holds_exactly_the_states_put_into_it() {
        let empty = States::default();
        assert!(empty.is_empty());
        assert_eq!(empty.iter().count(), 0);

        let one = empty.with(State::Invalid);
        assert!(!one.is_empty());
        assert_eq!(one.iter().collect::<Vec<_>>(), [State::Invalid]);
        assert_eq!(one.with(State::Invalid), one, "a state put twice is once");

        let every: States = State::ALL.into_iter().rev().collect();
        assert_eq!(every.iter().collect::<Vec<_>>(), State::ALL);
        for state in State::ALL {
            assert!(every.contains(state), "{state}");
            assert_eq!(
                one.contains(state),
                state == State::Invalid,
                "{state} in the set of one"
            );
        }
    }
}
