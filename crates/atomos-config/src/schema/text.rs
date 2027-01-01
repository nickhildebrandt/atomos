// SPDX-License-Identifier: Apache-2.0

//! The fields of text: those a person writes words into -- a description,
//! the project's organisation and title, an emergency contact's duty, a
//! role's description, and the reasons (`because:`) of an acknowledgement,
//! of a DNS allowance and of a recovery's confirmation -- each read in one
//! place, this module's `read`, which asks first whether the words hold a
//! secret.
//!
//! A private key or a token pasted among the words would be printed back
//! wherever the field is: a description in the verdict's box and in
//! `machine-info`, a reason on the line that says a finding is
//! acknowledged. So a field of text is read only after the crate's two
//! judgements have found neither in it -- whether it holds a private key
//! ([`atomos_secret_patterns::private_key()`]) and whether it holds a token
//! whose form only a secret has ([`atomos_secret_patterns::token()`]) --
//! and a value holding one is refused at its line by its kind, nothing of
//! it said: the refusal the SSH keys' field gives a private key pasted
//! there, which asks the same function, this module's `secret`. The
//! field's line, in that refusal and in any other, is drawn as a secret's
//! field's ([`crate::diagnostic::shown`]). A password among the words is
//! not judged: it has no form to be known by.

use atomos_yaml::Spanned;

use super::at;
use crate::error::Error;
use crate::project::LONGEST_METADATA;

/// The SSH keys' field, `ssh.users.keys`: no field of text, but the one a
/// private key is pasted into by mistake most, refused by the same refusal
/// and drawn in a refusal's line as a field of text is.
pub const SSH_KEYS: &str = "ssh.users.keys";

/// A field a person writes words into, by where it is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextField {
    /// What a machine is, or the project: `description`, the name a person
    /// sees for a machine in `machine-info`.
    Description,
    /// The organisation the project is for, which the release document
    /// begins with.
    Organisation,
    /// The project's title, which the release document begins with.
    Title,
    /// An emergency contact's duty, `emergency_contacts.duty`.
    Duty,
    /// What a role is for, `roles.description`.
    RoleDescription,
    /// Why a finding is acknowledged, `acknowledge.because`.
    Acknowledgement,
    /// Why a name a feed lists is let through, `allowances.because`.
    Allowance,
    /// Why a use of the recovery key was right, as its confirmation says,
    /// `recovery.used.confirmed.because`.
    Confirmation,
}

impl TextField {
    /// Every field of text.
    pub const ALL: [Self; 8] = [
        Self::Description,
        Self::Organisation,
        Self::Title,
        Self::Duty,
        Self::RoleDescription,
        Self::Acknowledgement,
        Self::Allowance,
        Self::Confirmation,
    ];

    /// Its path in its file, list entries left out, as a refusal names it
    /// and a refused line's mask reads it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Description => "description",
            Self::Organisation => "organisation",
            Self::Title => "title",
            Self::Duty => "emergency_contacts.duty",
            Self::RoleDescription => "roles.description",
            Self::Acknowledgement => "acknowledge.because",
            Self::Allowance => "allowances.because",
            Self::Confirmation => "recovery.used.confirmed.because",
        }
    }

    /// What it takes, as each refusal of it says.
    #[must_use]
    pub fn expected(self) -> String {
        match self {
            Self::Description | Self::RoleDescription => {
                "one line of text, with no tab or other control character".to_owned()
            }
            Self::Organisation | Self::Title | Self::Duty => format!(
                "one line of text, {LONGEST_METADATA} characters at most, with no control \
                 character and none that turns its direction"
            ),
            Self::Acknowledgement => {
                "a sentence saying why the configuration is right anyway".to_owned()
            }
            Self::Allowance => "a sentence saying why the name is safe".to_owned(),
            Self::Confirmation => "a sentence saying why the use is right".to_owned(),
        }
    }
}

/// `written`, the value of the field of text `field`, read: refused where
/// it holds a private key or a token ([`secret`]) -- asked before anything
/// else of it, so that no other refusal of the field is reached with one
/// --, the words otherwise, for the field's own checks.
///
/// # Errors
///
/// [`Error::Invalid`] at `written`, naming the secret's kind.
pub(crate) fn read<'w>(
    path: &str,
    field: TextField,
    written: &'w Spanned<String>,
) -> Result<&'w str, Error> {
    secret(path, (field.word(), &field.expected()), written, None)?;
    Ok(&written.value)
}

/// Refused at `written`, the value of `field`, where it holds a private key
/// or a token by the crate's judgements: the refusal names the kind, and
/// nothing of the value; `expected` is what the field takes, and `belongs`,
/// where given, says first where a private key of it belongs -- the SSH
/// keys' field's: on the machine one connects from.
///
/// # Errors
///
/// [`Error::Invalid`] at `written`.
pub(crate) fn secret(
    path: &str,
    (field, expected): (&str, &str),
    written: &Spanned<String>,
    belongs: Option<&str>,
) -> Result<(), Error> {
    let value = &written.value;
    let (problem, kind, remedy) =
        if let Some(kind) = atomos_secret_patterns::private_key(value.as_bytes()) {
            let remedy = "the key is now in this file: treat it as compromised and make a new \
                          pair; your shell's history may hold it too";
            let remedy = belongs.map_or_else(
                || remedy.to_owned(),
                |belongs| format!("{belongs}; {remedy}"),
            );
            ("this holds a private key", kind.to_string(), remedy)
        } else if let Some(form) = atomos_secret_patterns::token(value) {
            (
                "this holds a token",
                form.to_string(),
                "the token is now in this file: revoke it where it was issued and make a new \
                 one; your shell's history may hold it too"
                    .to_owned(),
            )
        } else {
            return Ok(());
        };
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(written),
        field: field.to_owned(),
        problem: problem.to_owned(),
        expected: expected.to_owned(),
        found: kind,
        remedy,
    }
    .at())
}
