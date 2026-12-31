// SPDX-License-Identifier: Apache-2.0

//! What a reading of a machine's hardware is (decision 0099 as amended
//! 2026-12-24, D-20261224-0220): a fact in one of four states, so that a
//! finding about the hardware stands only on a fact read where it is
//! authoritative.
//!
//! | State | Its word | What it means | What is said |
//! | --- | --- | --- | --- |
//! | [`Reading::Known`] | `known` | Read from its authority, corroborated where its reader requires it | A rule judges it |
//! | [`Reading::NotReported`] | `not-reported` | The platform, the driver or the firmware does not say it, and nothing failed | One neutral line, and only where a rule that applies needed it |
//! | [`Reading::Unread`] | `error` | A file was there and could not be read, or said what its writer never writes (decision 0308's `unread`) | Said as a warning, naming its file and error; no rule judges it |
//! | [`Reading::Host`] | `host` | The machine is a virtual one, and the fact is its host's -- the processor's flaws, which the guest's kernel says only as the host lets it | One neutral line, and only where a rule that applies needed it |
//!
//! The words are `lshardware`'s (`not-reported`, `error`), with `host` for
//! what only a virtual machine has; no second vocabulary.
//!
//! **No finding without a known fact, by construction:** a [`Known`] has no
//! public constructor, and a finding of a rule is made only from one
//! ([`crate::fitness::Finding::raised`]). Two public paths make one, and no
//! other:
//!
//! - this crate's readers ([`crate::inventory::Inventory::of`]), each by its
//!   rule of corroboration, where the kernel and the firmware say it;
//! - [`crate::inventory::read`], which reads back the record the hardware
//!   unit wrote with those readers (`atomos-update hardware`), each fact in
//!   the state its reader read it in, and refuses any line that is not.
//!
//! [`crate::inventory::Inventory::default`] is a machine of nothing, as
//! tests build one: it says every capability known absent and no way to
//! encrypt memory offered, and asserts no other fact -- its flaws are not
//! reported -- and nothing outside tests takes it.

use serde::{Serialize, Serializer};

/// A fact read from its authority, corroborated where its reader requires
/// it: made only by this crate's readers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Known<T>(T);

impl<T> Known<T> {
    /// `value`, read by a reader of this crate by its rule of corroboration
    /// -- the one way a fact becomes known.
    pub(crate) fn read(value: T) -> Self {
        Self(value)
    }

    /// What is known.
    #[must_use]
    pub fn value(&self) -> &T {
        &self.0
    }

    /// What is known, taken out of it.
    #[must_use]
    pub fn into_value(self) -> T {
        self.0
    }

    /// What `derive` derives from what is known, known as well: a fact a
    /// rule reads, from the fact a reader read.
    pub(crate) fn map<U>(self, derive: impl FnOnce(T) -> U) -> Known<U> {
        Known(derive(self.0))
    }
}

/// As what is known.
impl<T: Serialize> Serialize for Known<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

/// A fact about a machine, in one of its four states.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", content = "said", rename_all = "kebab-case")]
pub enum Reading<T> {
    /// Read from its authority.
    Known(Known<T>),
    /// Not said by the platform, the driver or the firmware: why.
    NotReported(Box<str>),
    /// A file that could not be read, or said what its writer never writes:
    /// which, and why.
    #[serde(rename = "error")]
    Unread(Box<str>),
    /// A virtual machine's, whose host has it.
    Host,
}

impl<T> Reading<T> {
    /// What is known, where it is.
    #[must_use]
    pub fn known(&self) -> Option<&T> {
        match self {
            Self::Known(known) => Some(known.value()),
            Self::NotReported(_) | Self::Unread(_) | Self::Host => None,
        }
    }

    /// The word its state is written with: `known`, `not-reported`, `error`
    /// or `host`.
    #[must_use]
    pub fn word(&self) -> &'static str {
        match self {
            Self::Known(_) => "known",
            Self::NotReported(_) => "not-reported",
            Self::Unread(_) => "error",
            Self::Host => "host",
        }
    }

    /// Why it is not known, as a person reads it; none where it is.
    #[must_use]
    pub fn why_not(&self) -> Option<String> {
        match self {
            Self::Known(_) => None,
            Self::NotReported(why) => Some(format!("not reported: {why}")),
            Self::Unread(why) => Some(format!("could not be read: {why}")),
            Self::Host => Some(
                "a virtual machine: its host has it, and lets the guest see it only in part"
                    .to_owned(),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Known, Reading};

    /// Each state says its word, whether it is known, and why it is not --
    /// the oracle the table of the module's documentation.
    #[test]
    fn each_state_says_its_word_and_why_it_is_not_known() {
        let states: [Reading<bool>; 4] = [
            Reading::Known(Known::read(true)),
            Reading::NotReported("no driver of this kernel says it".into()),
            Reading::Unread("sys/x: Permission denied".into()),
            Reading::Host,
        ];
        assert_eq!(
            states.iter().map(Reading::word).collect::<Vec<_>>(),
            ["known", "not-reported", "error", "host"]
        );
        assert_eq!(
            states.iter().map(Reading::known).collect::<Vec<_>>(),
            [Some(&true), None, None, None]
        );
        assert_eq!(
            states.iter().map(Reading::why_not).collect::<Vec<_>>(),
            [
                None,
                Some("not reported: no driver of this kernel says it".to_owned()),
                Some("could not be read: sys/x: Permission denied".to_owned()),
                Some(
                    "a virtual machine: its host has it, and lets the guest see it only in part"
                        .to_owned()
                ),
            ]
        );
        assert_eq!(
            states
                .iter()
                .map(|state| atomos_json::to_string(state).expect("JSON"))
                .collect::<Vec<_>>(),
            [
                r#"{"state":"known","said":true}"#,
                r#"{"state":"not-reported","said":"no driver of this kernel says it"}"#,
                r#"{"state":"error","said":"sys/x: Permission denied"}"#,
                r#"{"state":"host"}"#,
            ]
        );
    }
}
