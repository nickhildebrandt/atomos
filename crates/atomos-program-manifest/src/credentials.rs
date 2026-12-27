// SPDX-License-Identifier: Apache-2.0

//! What a unit's manager hands a program in place of a credential whose
//! source does not read ([`crate::ProgramManifest::credential_defaults`]).

use std::fmt;

/// A credential's default: what systemd hands where the credential's
/// source does not read (`SetCredential=<name>:<default>` beside its
/// `LoadCredential=`, systemd.exec(5)). Never empty, which systemd 257
/// refuses in a unit file ("Invalid syntax") and so fails the unit
/// (`243/CREDENTIALS`) where its source does not read; and of printable
/// ASCII without `%` or `\`, which a unit's line holds as it is -- systemd
/// reads specifiers and escapes into it. Never a secret: systemd shows a
/// `SetCredential=` to every process that asks the manager.
///
/// Only [`CredentialDefault::new`] makes one, and a constant made of one
/// is evaluated as the program is compiled, so an empty one is a compile
/// error (E0080), never a line systemd refuses:
///
/// ```
/// use atomos_program_manifest::CredentialDefault;
///
/// const UNMADE: CredentialDefault = CredentialDefault::new("not made yet");
/// assert_eq!(UNMADE.to_string(), "not made yet");
/// ```
///
/// ```compile_fail,E0080
/// use atomos_program_manifest::CredentialDefault;
///
/// // Empty: the form systemd refuses in a unit file.
/// const EMPTY: CredentialDefault = CredentialDefault::new("");
/// println!("{EMPTY}");
/// ```
///
/// ```compile_fail,E0080
/// use atomos_program_manifest::CredentialDefault;
///
/// // A specifier, which systemd would read as one.
/// const SPECIFIED: CredentialDefault = CredentialDefault::new("100%d");
/// println!("{SPECIFIED}");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CredentialDefault(&'static str);

impl CredentialDefault {
    /// `text` as a credential's default.
    ///
    /// # Panics
    ///
    /// Where `text` is empty, or holds what is not printable ASCII, a `%`
    /// or a `\`. In a constant the panic is the compiler's error.
    #[must_use]
    pub const fn new(text: &'static str) -> Self {
        assert!(
            !text.is_empty(),
            "a credential's default is never empty: systemd refuses that in a unit file"
        );
        let bytes = text.as_bytes();
        let mut at = 0;
        while at < bytes.len() {
            let byte = bytes[at];
            assert!(
                byte.is_ascii_graphic() || byte == b' ',
                "a credential's default is printable ASCII, one line of a unit"
            );
            assert!(
                byte != b'%' && byte != b'\\',
                "a credential's default holds no specifier and no escape"
            );
            at += 1;
        }
        Self(text)
    }

    /// Its text, as the unit's line says it.
    #[must_use]
    pub const fn text(self) -> &'static str {
        self.0
    }
}

impl fmt::Display for CredentialDefault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::CredentialDefault;

    #[test]
    fn a_default_is_one_line_systemd_reads_as_it_is_and_never_empty() {
        // Technique: partition -- empty, a specifier, an escape, a line's
        // end, and a sentence -- the compile_fail examples' texts made at
        // run time, so that each is refused for its own reason. Oracle:
        // systemd.exec(5) and systemd.unit(5): `SetCredential=` reads
        // specifiers and C escapes, and refuses an empty value in a unit
        // file; the panic's words.
        for (text, why) in [
            ("", "never empty"),
            ("100%d", "no specifier"),
            ("a\\nb", "no specifier"),
            ("a\nb", "printable ASCII"),
        ] {
            let refused =
                std::panic::catch_unwind(|| CredentialDefault::new(text)).expect_err("refused");
            let said = refused
                .downcast_ref::<&str>()
                .map(ToString::to_string)
                .or_else(|| refused.downcast_ref::<String>().cloned())
                .unwrap_or_default();
            assert!(said.contains(why), "{text:?}: {said}");
        }
        let made = CredentialDefault::new("k3s has not made it yet");
        assert_eq!(made.text(), "k3s has not made it yet");
        assert_eq!(made.to_string(), made.text());
    }
}
