// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! How the compositor's journal names a client ([`ClientName`]): by who
//! gave the name, each under its own word, so that no name an app chose
//! can read as one the compositor granted.
//!
//! A part of the shell is named by the role the compositor granted it as
//! it accepted its connection, by the unit its process runs in
//! ([`crate::access`]): `role=panel`. An app whose socket a sandbox made is
//! named by the id the sandbox gave it ([`crate::security_context`], set by
//! the launcher's role and never by the app): `app="..."`. Any other app by
//! the application id its own window set, which nobody checked:
//! `claimed="..."`. A word, never a prefix of one text: under one text, an
//! app that sets its id to a role's spelling would read as that part of the
//! shell.
//!
//! A name another gave is foreign text: it reaches a line once, where the
//! name is built ([`ForeignName`]), whole, in atomos's one quoted form of
//! another's text ([`atomos_terminal_text::Foreign`]), so that no control,
//! line break or bidirectional mark of it acts on whoever reads the line,
//! splits the line or reorders it, and its end is its closing quote. Its
//! length is bounded where it enters, by the protocol's quotas
//! ([`crate::quota`]): an application id holds
//! [`APP_ID_BYTES`](crate::quota::APP_ID_BYTES), a longer one is not kept;
//! a sandbox's metadata [`SANDBOX_METADATA_BYTES`](crate::quota::SANDBOX_METADATA_BYTES),
//! a longer one is the protocol's error; a title
//! [`TITLE_BYTES`](crate::quota::TITLE_BYTES). A field of the program's own
//! is data, which a cut would make wrong, and goes whole (decision 0256).
//!
//! Every line of the compositor that names a client names it so: the
//! attribution of frames, a window that does not answer, and a sandbox's
//! socket, whose name is built here once
//! ([`ContextListenerSource::name`](crate::security_context::ContextListenerSource::name)).

use std::fmt;

use atomos_terminal_text::Foreign;
use atomos_wayland_protocols::role::ShellRole;

use crate::access::{Access, SandboxIdentity};

/// A name another gave -- an app, or the sandbox that made its socket --
/// as a line says it: whole, in atomos's one quoted form of another's text.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ForeignName {
    /// The name's quoted form, the only form it is held in.
    quoted: String,
}

impl ForeignName {
    /// The name `text`, which another gave.
    #[must_use]
    pub fn new(text: &str) -> Self {
        Self {
            quoted: Foreign::from(text).quoted(),
        }
    }
}

/// The name as a line says it: quoted.
impl fmt::Display for ForeignName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.quoted)
    }
}

/// Who a client is, as the compositor's journal names it: by who gave the
/// name ([module documentation](self)).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClientName {
    /// A part of the shell, by the role the compositor granted it.
    Role(ShellRole),
    /// An app, by the id the sandbox that made its socket gave it.
    Sandboxed(ForeignName),
    /// An app, by the application id its own window claims; the empty
    /// name for one that claims none.
    Claimed(ForeignName),
}

impl ClientName {
    /// The client of `access` named: by its role where it is a part of the
    /// shell, by its sandbox's id for it where its sandbox gave one, and
    /// otherwise by `claimed`, the application id its window set, where
    /// it set one.
    #[must_use]
    pub fn of(access: &Access, claimed: Option<&str>) -> Self {
        match access {
            Access::Shell(role) => Self::Role(*role),
            Access::Sandboxed(identity) => Self::of_sandbox(identity, claimed),
            Access::Public => Self::Claimed(ForeignName::new(claimed.unwrap_or_default())),
        }
    }

    /// An app of the sandbox `identity` named: by the id the sandbox gave
    /// it, and where it gave none, by `claimed` as [`ClientName::of`] names
    /// any other app -- before a window claims anything, the empty claim.
    #[must_use]
    pub fn of_sandbox(identity: &SandboxIdentity, claimed: Option<&str>) -> Self {
        identity.app_id.as_deref().map_or_else(
            || Self::Claimed(ForeignName::new(claimed.unwrap_or_default())),
            |app_id| Self::Sandboxed(ForeignName::new(app_id)),
        )
    }

    /// The word the name is said under: who gave it.
    #[must_use]
    pub const fn word(&self) -> &'static str {
        match self {
            Self::Role(_) => "role",
            Self::Sandboxed(_) => "app",
            Self::Claimed(_) => "claimed",
        }
    }
}

/// The name as a line says it: its word, `=` and the name -- a role's word
/// or a foreign name's quoted form:
/// `role=panel`, `app="de.ts13.atomos.Clocks"`, `claimed="org.example"`.
impl fmt::Display for ClientName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let word = self.word();
        match self {
            Self::Role(role) => write!(formatter, "{word}={}", role.word()),
            Self::Sandboxed(name) | Self::Claimed(name) => write!(formatter, "{word}={name}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_terminal_text::unquoted;
    use atomos_wayland_protocols::role::ShellRole;
    use proptest::prelude::*;

    use super::{ClientName, ForeignName};
    use crate::access::{Access, SandboxIdentity};
    use crate::quota::{APP_ID_BYTES, SANDBOX_METADATA_BYTES, TITLE_BYTES};

    /// A sandbox's identity that gives `app_id`.
    fn identity(app_id: Option<&str>) -> SandboxIdentity {
        SandboxIdentity {
            engine: Some("de.ts13.atomos.sandbox".to_owned()),
            app_id: app_id.map(str::to_owned),
            instance_id: None,
        }
    }

    /// Verifies: REQ-COMPOSITOR-4. Technique: decision-table (each access
    /// with and without a claim; a sandbox with and without an id; a
    /// sandbox's socket before any window).
    /// Oracle: specification (who gave the name, under its own word).
    #[test]
    fn a_name_is_said_under_the_word_of_who_gave_it() {
        for (access, claimed, said) in [
            (Access::Shell(ShellRole::Panel), Some("x"), "role=panel"),
            (
                Access::Shell(ShellRole::CloseDialog),
                None,
                "role=close-dialog",
            ),
            (
                Access::Sandboxed(identity(Some("de.ts13.atomos.Clocks"))),
                Some("shell:panel"),
                r#"app="de.ts13.atomos.Clocks""#,
            ),
            (
                Access::Sandboxed(identity(None)),
                Some("org.example.Mine"),
                r#"claimed="org.example.Mine""#,
            ),
            (Access::Sandboxed(identity(None)), None, r#"claimed="""#),
            (
                Access::Public,
                Some("de.ts13.atomos.Files"),
                r#"claimed="de.ts13.atomos.Files""#,
            ),
            (Access::Public, None, r#"claimed="""#),
        ] {
            assert_eq!(
                ClientName::of(&access, claimed).to_string(),
                said,
                "{access:?} claiming {claimed:?}"
            );
        }
        for (app_id, said) in [
            (Some("org.example.Served"), r#"app="org.example.Served""#),
            (None, r#"claimed="""#),
        ] {
            assert_eq!(
                ClientName::of_sandbox(&identity(app_id), None).to_string(),
                said
            );
        }
    }

    /// Verifies: REQ-COMPOSITOR-4. Technique: partition (a role's own
    /// spelling, the old prefix, a line break, a control, a bidirectional
    /// mark, white space alone, a quote, and the longest an id, a sandbox's
    /// metadata and a title may be). Oracle: specification (the one quoted
    /// form, whole; a claim is never a role).
    #[test]
    fn an_app_s_own_name_cannot_pass_for_a_part_of_the_shell_nor_break_a_line() {
        for (claimed, said) in [
            ("panel", r#"claimed="panel""#),
            ("shell:panel", r#"claimed="shell:panel""#),
            ("role=panel", r#"claimed="role=panel""#),
            (
                "Clocks\nATOMOS_FRAMES_DRAWN=0",
                r#"claimed="Clocks\nATOMOS_FRAMES_DRAWN=0""#,
            ),
            ("Clocks\x1b[2J\x07", r#"claimed="Clocks\x1b[2J\x07""#),
            ("\u{202e}lenap", r#"claimed="\u{202e}lenap""#),
            ("   ", r#"claimed="   ""#),
            ("a\" role=panel", r#"claimed="a\" role=panel""#),
        ] {
            let name = ClientName::of(&Access::Public, Some(claimed));
            assert_eq!(name.to_string(), said, "{claimed:?}");
        }
        for bytes in [APP_ID_BYTES, SANDBOX_METADATA_BYTES, TITLE_BYTES] {
            let longest = "a".repeat(bytes);
            assert_eq!(
                ForeignName::new(&longest).to_string(),
                format!("\"{longest}\""),
                "{bytes} bytes, whole"
            );
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-COMPOSITOR-4. Technique: property, over any
        /// text, the longest a title may be among them. Oracle: relation
        /// (the value reads back into the whole name) and invariant (one
        /// line; a claim's word, never a role's).
        #[test]
        fn any_claimed_name_reads_back_as_its_one_value(
            claimed in prop_oneof![any::<String>(), "(?s).{1000,1024}"]
        ) {
            let name = ClientName::of(&Access::Public, Some(&claimed));
            let said = name.to_string();
            prop_assert!(!said.contains('\n'));
            let value = said.strip_prefix("claimed=").expect("the claim's word");
            prop_assert_eq!(unquoted(value), Some(claimed.into_bytes()));
        }
    }
}
