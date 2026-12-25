// SPDX-License-Identifier: Apache-2.0

//! `passwords`: the project's one password policy (decision 0270), for
//! every password a person of the project chooses -- at the machine's
//! screen and console, in Identity, wherever one is set -- whether or not
//! the project runs Identity or any service.
//!
//! ```yaml
//! passwords:
//!   minimum_length: 8
//! ```
//!
//! Optional: a project that writes none has the standard, NIST SP
//! 800-63B-4's -- fifteen characters at least, every character of Unicode
//! allowed up to 120, no rule of composition, no expiry, the list of
//! compromised passwords every release ships, and a growing wait after
//! failed attempts that never locks an account for good. The one thing a
//! project may write is the minimum, from 8 to 64: below 15 it is right
//! only where every login also asks a second factor, and is a weakening
//! the project acknowledges ([`below_standard`]). Everything else is the
//! standard, and not written: a weaker list, rules of composition or an
//! expiry would make passwords weaker, not stronger.

use atomos_password_policy::policy::{FLOOR, HIGHEST_MINIMUM, Policy, STANDARD_MINIMUM};
use atomos_yaml::Spanned;
use serde::Deserialize;

use super::at;
use crate::error::Error;
use crate::schema::registry::{Absence, Block, Described, Field, Kind};
use crate::warnings::{self, Warning};

/// The project's one password policy, for every password a person of the
/// project chooses (decision 0270).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Passwords {
    /// The fewest characters a person's password may have: 15 where it is
    /// not written.
    pub minimum_length: Spanned<u16>,
}

impl Described for Passwords {
    const BLOCK: &'static Block = {
        let (minimum_length,) = match None::<&Self> {
            Some(Self { minimum_length }) => (Some(minimum_length),),
            None => (None,),
        };
        &Block {
            name: "Passwords",
            help: "The project's one password policy, for every password a person of the project \
                   chooses (decision 0270).",
            closed: true,
            fields: &[Field::of(
                minimum_length,
                "minimum_length",
                Kind::Standard,
                Absence::Refused(
                    "the block's one field: `passwords` is written only to depart from the \
                        standard's fifteen, from 8 to 64, and below fifteen it is \
                        `passwords-below-standard`, right only where every login asks a second \
                        factor; fifteen written is turned away",
                ),
                "The fewest characters a person's password may have: 15 where it is not written.",
            )],
        }
    };
}

impl Passwords {
    /// The policy the block writes; one out of range is refused by
    /// [`validate`] before anything asks.
    #[must_use]
    pub fn policy(&self) -> Policy {
        Policy::of(self.minimum_length.value).unwrap_or_default()
    }
}

/// Check the block on its own terms: a minimum from 8 to 64, and not the
/// standard's own, which is written only to depart from it (D6).
///
/// # Errors
///
/// [`Error::Invalid`] at a minimum out of that range, or at the standard's
/// fifteen written.
pub fn validate(path: &str, passwords: &Passwords) -> Result<(), Error> {
    let minimum = &passwords.minimum_length;
    if minimum.value == STANDARD_MINIMUM {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(minimum),
            field: "passwords.minimum_length".to_owned(),
            problem: "the standard written: every password has fifteen characters at least \
                      without it"
                .to_owned(),
            expected: format!(
                "no `passwords`, or a minimum from {FLOOR} to {HIGHEST_MINIMUM} other than \
                 {STANDARD_MINIMUM}"
            ),
            found: format!("minimum_length: {STANDARD_MINIMUM}"),
            remedy: "take the block out: atomos's standard is written only to depart from it \
                     (Q-518, decision 0100)"
                .to_owned(),
        }
        .at());
    }
    Policy::of(minimum.value).map(|_| ()).map_err(|_| {
        crate::error::Invalid {
            path: path.to_owned(),
            location: at(minimum),
            field: "passwords.minimum_length".to_owned(),
            problem: "not a minimum a password policy can have".to_owned(),
            expected: format!("{FLOOR} to {HIGHEST_MINIMUM}"),
            found: minimum.value.to_string(),
            remedy: format!(
                "below {FLOOR} no second factor makes a password strong enough, and above \
                 {HIGHEST_MINIMUM} a person has fewer than the 64 characters NIST asks to be \
                 allowed; leave the field out for the standard, {STANDARD_MINIMUM}"
            ),
        }
        .at()
    })
}

/// The warning of a minimum below the standard
/// ([`warnings::PASSWORDS_BELOW_STANDARD`]): right only where every login
/// asks a second factor as well, which the project acknowledges with its
/// reason.
#[must_use]
pub fn below_standard(passwords: &Passwords) -> Option<Warning> {
    let minimum = &passwords.minimum_length;
    passwords.policy().below_standard().then(|| {
        Warning::held(
            &warnings::PASSWORDS_BELOW_STANDARD,
            format!("passwords.minimum_length: {}", minimum.value),
            format!(
                "a person's password may have {} characters (passwords.minimum_length, line {}), \
                 fewer than the {STANDARD_MINIMUM} NIST SP 800-63B-4 asks where a password is the \
                 only factor: right only where every login also asks a second one",
                minimum.value,
                minimum.defined.line()
            ),
        )
        .at("passwords.minimum_length", at(minimum))
    })
}

#[cfg(test)]
mod tests {
    use super::{Passwords, below_standard, validate};

    fn passwords(text: &str) -> Passwords {
        atomos_yaml::read(text).expect("it reads")
    }

    /// Verifies: REQ-LOGIN-6. Technique: boundary, partition. Oracle: specification.
    #[test]
    fn a_minimum_from_eight_to_sixty_four_is_the_policy_s() {
        let written = passwords("minimum_length: 20\n");
        assert!(validate("p", &written).is_ok());
        assert_eq!(written.policy().minimum(), 20);
        assert!(below_standard(&written).is_none());
        for refused in ["minimum_length: 7\n", "minimum_length: 65\n"] {
            let said = validate("p", &passwords(refused))
                .expect_err("out of range")
                .to_string();
            assert!(said.contains("passwords.minimum_length"), "{said}");
            assert!(said.contains("8 to 64"), "{said}");
        }
        // An out-of-range minimum never reaches a policy: the standard.
        assert_eq!(passwords("minimum_length: 7\n").policy().minimum(), 15);
    }

    /// Verifies: REQ-LOGIN-7. Technique: boundary. Oracle: specification.
    #[test]
    fn a_minimum_below_fifteen_is_a_weakening_said_where_it_is_written() {
        let warning = below_standard(&passwords("minimum_length: 8\n")).expect("a warning");
        assert_eq!(warning.id(), "passwords-below-standard");
        let said = &warning.text;
        assert!(
            said.starts_with(
                "a person's password may have 8 characters (passwords.minimum_length, line 1)"
            ),
            "{said}"
        );
        assert!(below_standard(&passwords("minimum_length: 16\n")).is_none());
    }

    /// Verifies: REQ-LOGIN-6. Technique: partition. Oracle: specification.
    #[test]
    fn the_standard_s_fifteen_written_is_turned_away() {
        let said = validate("p", &passwords("minimum_length: 15\n"))
            .expect_err("the standard written")
            .to_string();
        assert!(said.contains("the standard written"), "{said}");
        assert!(said.contains("passwords.minimum_length"), "{said}");
    }
}
