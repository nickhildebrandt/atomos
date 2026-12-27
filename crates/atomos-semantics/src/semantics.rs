// SPDX-License-Identifier: Apache-2.0

//! What a person sees of one element -- its role, its name, its states and
//! its value -- and the one line a golden writes it as.

use std::fmt;

use atomos_terminal_text::Foreign;

use crate::{Role, States};

/// What an element holds that a person reads or sets.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// A text: what a field holds.
    Text(String),
    /// A number within its range: a slider's, a spin button's, a progress
    /// bar's.
    Number {
        /// The number the element shows.
        current: f64,
        /// The least it can be.
        minimum: f64,
        /// The most it can be.
        maximum: f64,
    },
    /// A value a person sees only as a mask: a password field's, whose text
    /// is never read here.
    Masked,
}

impl fmt::Display for Value {
    /// The value as a golden writes it: a text between double quotes in
    /// the one quoted form of another's text (`"Ada"`), a number with its
    /// range (`5 (0 to 10)`), or `masked`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(text) => formatter.write_str(&Foreign::from(text.as_str()).quoted()),
            Self::Number {
                current,
                minimum,
                maximum,
            } => write!(formatter, "{current} ({minimum} to {maximum})"),
            Self::Masked => formatter.write_str("masked"),
        }
    }
}

/// What a person sees of one element: its [`Role`], its name, its
/// [`States`] and its [`Value`].
///
/// The name is the text a person reads on the element or beside it -- a
/// button's label, the title of the row a switch stands in -- and empty
/// for an element a person reads no name of, a separator. A
/// [`Role::PasswordField`]'s value is [`Value::Masked`] whatever it is
/// given, so that no golden, query or inspector reads a password through
/// it.
///
/// ```
/// use atomos_semantics::{Role, Semantics, State, States, Value};
///
/// let volume = Semantics::new(Role::Slider, "Volume")
///     .with_states(States::default().with(State::Focused))
///     .with_value(Value::Number { current: 40.0, minimum: 0.0, maximum: 100.0 });
/// assert_eq!(volume.to_string(), r#"slider "Volume" [focused] 40 (0 to 100)"#);
///
/// let password = Semantics::new(Role::PasswordField, "Password")
///     .with_value(Value::Text("hunter2".to_owned()));
/// assert_eq!(password.value(), Some(&Value::Masked));
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct Semantics {
    /// What kind of element it is.
    role: Role,
    /// The text a person reads as its name; empty for none.
    name: String,
    /// The states it is in.
    states: States,
    /// What it holds, if anything; [`Value::Masked`] for a password field.
    value: Option<Value>,
}

impl Semantics {
    /// An element of `role` named `name`, in no state, holding no value --
    /// but a password field, which holds [`Value::Masked`] from the start.
    #[must_use]
    pub fn new(role: Role, name: impl Into<String>) -> Self {
        Self {
            role,
            name: name.into(),
            states: States::default(),
            value: (role == Role::PasswordField).then_some(Value::Masked),
        }
    }

    /// The element in `states`.
    #[must_use]
    pub fn with_states(self, states: States) -> Self {
        Self { states, ..self }
    }

    /// The element holding `value`; a password field holds
    /// [`Value::Masked`] whatever it is given. The password field never
    /// gives its text here, which lives in secret memory alone (the brief
    /// uipasswordfield); the mask is what keeps a golden, a query and the
    /// inspector from ever showing one.
    #[must_use]
    pub fn with_value(self, value: Value) -> Self {
        let value = if self.role == Role::PasswordField {
            Value::Masked
        } else {
            value
        };
        Self {
            value: Some(value),
            ..self
        }
    }

    /// What kind of element it is.
    #[must_use]
    pub const fn role(&self) -> Role {
        self.role
    }

    /// The text a person reads as its name; empty for none.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The states it is in.
    #[must_use]
    pub const fn states(&self) -> States {
        self.states
    }

    /// What it holds, if anything.
    #[must_use]
    pub const fn value(&self) -> Option<&Value> {
        self.value.as_ref()
    }
}

impl fmt::Display for Semantics {
    /// The element as one line of a golden, `role "name" [states] value`:
    /// its role's word; its name in the one quoted form of another's text,
    /// so that the line stays one line and no two names read alike, left
    /// out where it has none -- but before a text, which is quoted alike,
    /// so that the first quoted text of a line is always its name; its
    /// states, unless it is in none, in the order they are declared,
    /// between square brackets and separated by `, `; and its value, if it
    /// holds one.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.role.word())?;
        if !self.name.is_empty() || matches!(self.value, Some(Value::Text(_))) {
            write!(formatter, " {}", Foreign::from(self.name.as_str()).quoted())?;
        }
        if !self.states.is_empty() {
            formatter.write_str(" [")?;
            for (at, state) in self.states.iter().enumerate() {
                if at > 0 {
                    formatter.write_str(", ")?;
                }
                formatter.write_str(state.word())?;
            }
            formatter.write_str("]")?;
        }
        if let Some(value) = &self.value {
            write!(formatter, " {value}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Semantics, Value};
    use crate::{Role, State, States};

    /// Verifies: R11.5. Technique: partition. Oracle: specification (the
    /// golden's line, `role "name" [states] value`, each part present or
    /// absent).
    #[test]
    fn an_element_is_written_as_its_role_name_states_and_value() {
        assert_eq!(Semantics::new(Role::Separator, "").to_string(), "separator");
        assert_eq!(
            Semantics::new(Role::Button, "Equals").to_string(),
            r#"button "Equals""#
        );
        assert_eq!(
            Semantics::new(Role::CheckBox, "Wrap Lines")
                .with_states(States::default().with(State::Focused).with(State::Checked))
                .to_string(),
            r#"check-box "Wrap Lines" [focused, checked]"#
        );
        assert_eq!(
            Semantics::new(Role::TextField, "12 + 3").to_string(),
            r#"text-field "12 + 3""#,
            "a name alone"
        );
        assert_eq!(
            Semantics::new(Role::TextField, "")
                .with_value(Value::Text("12 + 3".to_owned()))
                .to_string(),
            r#"text-field "" "12 + 3""#,
            "a text without a name: the empty name is written, so the text is no name"
        );
        assert_eq!(
            Semantics::new(Role::Slider, "")
                .with_value(Value::Number {
                    current: -2.0,
                    minimum: -10.0,
                    maximum: 10.0
                })
                .to_string(),
            "slider -2 (-10 to 10)",
            "a number without a name"
        );
        assert_eq!(
            Semantics::new(Role::ProgressBar, "Copying")
                .with_states(States::default().with(State::Busy))
                .with_value(Value::Number {
                    current: 0.25,
                    minimum: 0.0,
                    maximum: 1.0
                })
                .to_string(),
            r#"progress-bar "Copying" [busy] 0.25 (0 to 1)"#
        );
    }

    /// Verifies: R11.5. Technique: partition. Oracle: specification (a
    /// name or text of another's, with a line feed, a double quote, a
    /// backslash, a control and a bidirectional override, is one line in
    /// the one quoted form).
    #[test]
    fn a_name_and_a_text_are_written_on_one_line_in_the_quoted_form() {
        let line = Semantics::new(
            Role::Label,
            "two\nlines \"quoted\" \\n \u{1b}[2J \u{202e}txt",
        )
        .with_value(Value::Text("a\tb".to_owned()))
        .to_string();
        assert_eq!(
            line,
            r#"label "two\nlines \"quoted\" \\n \x1b[2J \u{202e}txt" "a\tb""#
        );
        assert!(!line.contains('\n'));
    }

    /// Verifies: R11.5. Technique: partition. Oracle: specification (a
    /// password field holds a mask from the start, and whatever value it is
    /// given; another role holds what it is given).
    #[test]
    fn a_password_field_holds_a_mask_whatever_it_is_given() {
        let field = Semantics::new(Role::PasswordField, "Password");
        assert_eq!(field.value(), Some(&Value::Masked));
        for given in [
            Value::Text("correct horse".to_owned()),
            Value::Number {
                current: 1.0,
                minimum: 0.0,
                maximum: 2.0,
            },
        ] {
            let field = field.clone().with_value(given);
            assert_eq!(field.value(), Some(&Value::Masked));
            assert_eq!(field.to_string(), r#"password-field "Password" masked"#);
        }
        let entry = Semantics::new(Role::TextField, "Name");
        assert_eq!(entry.value(), None);
        let entry = entry.with_value(Value::Text("Ada".to_owned()));
        assert_eq!(entry.value(), Some(&Value::Text("Ada".to_owned())));
        assert_eq!(entry.role(), Role::TextField);
        assert_eq!(entry.name(), "Name");
        assert!(entry.states().is_empty());
    }
}
