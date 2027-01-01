// SPDX-License-Identifier: Apache-2.0

//! A polkit action as the authority knows it: its identifier, its texts,
//! its implicit authorisations for a subject in no local session, in an
//! inactive one and in the active one, the actions it implies and the
//! users who may check it for others -- what polkit(8) and its DTD say an
//! action declares.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// The longest an action's identifier may be: D-Bus's longest name.
pub const LONGEST_IDENTIFIER: usize = 255;

/// An implicit authorisation (polkit(8), "DECLARING ACTIONS"): what a
/// subject is answered without a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Implicit {
    /// Not authorised.
    No,
    /// Authorised.
    Yes,
    /// The subject's own person authenticates.
    AuthSelf,
    /// The subject's own person authenticates, and the answer is kept a
    /// while.
    AuthSelfKeep,
    /// An administrator authenticates.
    AuthAdmin,
    /// An administrator authenticates, and the answer is kept a while.
    AuthAdminKeep,
}

impl Implicit {
    /// Every implicit authorisation.
    pub const ALL: [Self; 6] = [
        Self::No,
        Self::Yes,
        Self::AuthSelf,
        Self::AuthSelfKeep,
        Self::AuthAdmin,
        Self::AuthAdminKeep,
    ];

    /// The word for it, as an action's file writes it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::No => "no",
            Self::Yes => "yes",
            Self::AuthSelf => "auth_self",
            Self::AuthSelfKeep => "auth_self_keep",
            Self::AuthAdmin => "auth_admin",
            Self::AuthAdminKeep => "auth_admin_keep",
        }
    }

    /// Whether the answer to a challenge is kept a while.
    #[must_use]
    pub fn keeps(self) -> bool {
        matches!(self, Self::AuthSelfKeep | Self::AuthAdminKeep)
    }
}

impl std::str::FromStr for Implicit {
    type Err = Unknown;

    /// The implicit authorisation [`Implicit::word`] writes as `word`.
    fn from_str(word: &str) -> Result<Self, Unknown> {
        Self::ALL
            .into_iter()
            .find(|implicit| implicit.word() == word)
            .ok_or(Unknown)
    }
}

atomos_error::error! {
    /// A word that is no implicit authorisation's.
    #[error(
        "no implicit authorisation is called so: no, yes, auth_self, auth_self_keep, auth_admin and \
         auth_admin_keep are"
    )]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Unknown;
}

/// Where the subject stands, as polkit tells its implicit authorisations
/// apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Standing {
    /// In no local session: none, a remote one, one at no seat.
    Any,
    /// In a local session that is not the active one of its seat.
    Inactive,
    /// In the active local session of its seat.
    Active,
}

/// An action's implicit authorisations, one for each [`Standing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Defaults {
    /// For a subject in no local session, `allow_any`.
    pub any: Implicit,
    /// For one in an inactive local session, `allow_inactive`.
    pub inactive: Implicit,
    /// For one in the active local session, `allow_active`.
    pub active: Implicit,
}

impl Defaults {
    /// What a subject standing so is answered.
    #[must_use]
    pub fn of(self, standing: Standing) -> Implicit {
        match standing {
            Standing::Any => self.any,
            Standing::Inactive => self.inactive,
            Standing::Active => self.active,
        }
    }
}

/// A text of an action's, in the file's own language and in those it was
/// translated into.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Texts {
    /// As written without `xml:lang`.
    pub text: String,
    /// By the language its `xml:lang` names.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub translated: BTreeMap<String, String>,
    /// The gettext domain its text is translated in at run time, its
    /// `gettext-domain` -- the element's, else its action's, else its
    /// file's -- where one is named (systemd's actions name `systemd`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub domain: String,
}

/// An action, compiled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Action {
    /// What it is, `<description>`.
    pub description: Texts,
    /// What the person is told it needs, `<message>`.
    pub message: Texts,
    /// Who ships it, `<vendor>`, the file's where the action names none.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub vendor: String,
    /// Where they are, `<vendor_url>`, the same way.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub vendor_url: String,
    /// Its icon's name, `<icon_name>`, the same way.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub icon_name: String,
    /// Its implicit authorisations.
    pub defaults: Defaults,
    /// The actions a subject authorised for it is authorised for too
    /// (`org.freedesktop.policykit.imply`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub implies: BTreeSet<String>,
    /// The users, besides root, who may check it for any subject and pass
    /// details (`org.freedesktop.policykit.owner`), by uid.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub owners: BTreeSet<u32>,
    /// Its other annotations, by key.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
}

/// Whether `identifier` is an action's: words of ASCII letters, digits,
/// `-` and `_`, apart by single dots, at most [`LONGEST_IDENTIFIER`] bytes,
/// in reverse-DNS order as polkit(8) asks (`org.freedesktop.login1.chvt`).
#[must_use]
pub fn identifier(identifier: &str) -> bool {
    identifier.len() <= LONGEST_IDENTIFIER
        && identifier.split('.').all(|word| {
            !word.is_empty()
                && word
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
}
