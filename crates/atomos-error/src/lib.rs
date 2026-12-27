// SPDX-License-Identifier: Apache-2.0

//! An error said: whole, as one line, each cause under it once (§5d rule
//! 39) -- the one way an error becomes text, for a program's last word, a
//! line for the journal, a refusal in a report, a test's failure.
//!
//! ## Why it is a crate of its own
//!
//! Every crate says its errors this way, and the CI's driver among them;
//! the driver must build while a product crate does not (decision 0059), so
//! the function is in a leaf that depends on nothing (decision 0200). Every
//! caller names it here, as `atomos_error::said`: a crate does not hand on
//! another workspace crate's item (§5d rule 11).
//!
//! A JSON document that does not parse is said the one way too, by the
//! kind of its fault (`json::fault`), behind the feature `serde_json`,
//! which the crates that read JSON ask for.

#![forbid(unsafe_code)]

#[cfg(feature = "serde_json")]
pub mod json;

/// An error and every cause under it, as one line: for the places an error
/// stops being an error and becomes text -- a line for the journal, a
/// sandbox's refusal, a cache's complaint in the build report, a program's
/// last word, a test's failure. An error says its cause once, and in
/// `source()` when the cause is an error (§6), so its own message alone
/// leaves out why; this is the one way an error is shown whole (§5d rule
/// 39).
///
/// Each cause is said once. A layer of another crate's that writes its
/// source into its own message and returns it as `source()` too -- which
/// §6 forbids atomos's own -- would say it twice: a cause whose whole text
/// the layer directly above it holds is passed over, and the walk goes on
/// beneath it. Only that layer is asked: a short cause -- "gone", "timed
/// out" -- that a message further up happens to contain is still said.
#[must_use]
pub fn said(error: &dyn std::error::Error) -> String {
    let mut line = error.to_string();
    let mut above = line.clone();
    let mut cause = error.source();
    while let Some(next) = cause {
        let text = next.to_string();
        if !above.contains(&text) {
            line.push_str(": ");
            line.push_str(&text);
        }
        above = text;
        cause = next.source();
    }
    line
}

#[cfg(test)]
mod tests {
    use super::said;

    #[derive(Debug, thiserror::Error)]
    #[error("the vault does not open")]
    struct Refused(#[source] std::io::Error);

    #[derive(Debug, thiserror::Error)]
    #[error("the keyring stopped")]
    struct Stopped(#[source] Refused);

    /// A layer as another crate may write one: its source in its message,
    /// and returned as `source()` too -- by hand, as §6 lets no error of
    /// atomos's own be written.
    #[derive(Debug)]
    struct Repeating(Refused);

    impl std::fmt::Display for Repeating {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(formatter, "the store failed: {}", self.0)
        }
    }

    impl std::error::Error for Repeating {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.0)
        }
    }

    #[derive(Debug, thiserror::Error)]
    #[error("the build stopped")]
    struct Halted(#[source] Repeating);

    #[test]
    fn a_failure_is_said_with_each_cause_under_it_once() {
        let failure = Stopped(Refused(std::io::Error::other("the disk is gone")));
        assert_eq!(
            said(&failure),
            "the keyring stopped: the vault does not open: the disk is gone"
        );
        assert_eq!(said(&std::io::Error::other("alone")), "alone");
    }

    #[test]
    fn a_cause_a_message_already_says_is_not_said_again() {
        let failure = Halted(Repeating(Refused(std::io::Error::other(
            "the disk is gone",
        ))));
        assert_eq!(
            said(&failure),
            "the build stopped: the store failed: the vault does not open: the disk is gone"
        );
    }

    /// A layer that names where it failed, its path ending in a word its
    /// cause's message is.
    #[derive(Debug, thiserror::Error)]
    #[error("the cache at /var/cache/gone")]
    struct Placed(#[source] Refused);

    #[test]
    fn a_cause_a_layer_further_up_happens_to_contain_is_still_said() {
        let failure = Placed(Refused(std::io::Error::other("gone")));
        assert_eq!(
            said(&failure),
            "the cache at /var/cache/gone: the vault does not open: gone"
        );
    }

    #[test]
    fn an_operating_system_error_is_said_with_its_number() {
        let full = Refused(std::io::Error::from_raw_os_error(28));
        assert_eq!(
            said(&full),
            "the vault does not open: No space left on device (os error 28)"
        );
    }
}
