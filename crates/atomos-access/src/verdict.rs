// SPDX-License-Identifier: Apache-2.0

//! One answer every asker gives, ordered from the least it grants to the
//! most: `Refuse < Ask < Once < Allow` ([`Grade`]), with the reason it was
//! given.
//!
//! **An error is a refusal, by construction** (the CVE-2021-3560 class: an
//! authority that took a vanished caller's error for a yes). A decision
//! that can fail returns a `Result`, and the one way from it to a verdict
//! is [`Verdict::of`], which turns every error into
//! [`Answer::Refuse`] with the error said whole as the reason; the
//! [`Default`] verdict is a refusal too, so a verdict nobody gave refuses.
//! **No question is asked without presence**: [`Verdict::ask`] takes the
//! [`Present`] that only [`crate::presence::presence`] makes.
//!
//! Where several tables answer one request, the answer is the least of
//! theirs ([`Verdict::least`]): a narrowing never grants more.

use crate::presence::Present;

/// How much a verdict grants, in order: what [`Verdict`]s are compared by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Grade {
    /// Nothing.
    Refuse,
    /// Nothing yet: the person is asked.
    Ask,
    /// This one request.
    Once,
    /// The request, and the same again as the grant says.
    Allow,
}

impl Grade {
    /// Every grade, least first.
    pub const ALL: [Self; 4] = [Self::Refuse, Self::Ask, Self::Once, Self::Allow];

    /// The word for it, as the access record writes it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Refuse => "refuse",
            Self::Ask => "ask",
            Self::Once => "once",
            Self::Allow => "allow",
        }
    }
}

impl std::str::FromStr for Grade {
    type Err = Unknown;

    /// The grade [`Grade::word`] writes as `word`.
    fn from_str(word: &str) -> Result<Self, Unknown> {
        Self::ALL
            .into_iter()
            .find(|grade| grade.word() == word)
            .ok_or(Unknown)
    }
}

atomos_error::error! {
    /// A word that is no grade's.
    #[error("no verdict is called so: refuse, ask, once and allow are")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Unknown;
}

/// What a verdict answers.
#[derive(Debug, PartialEq, Eq)]
pub enum Answer<F> {
    /// Refused.
    Refuse,
    /// The person is asked, in the asker's form `F`, being present.
    Ask {
        /// What the dialog is asked to show.
        form: F,
        /// The proof that the person was present.
        present: Present,
    },
    /// Granted for this one request.
    Once,
    /// Granted.
    Allow,
}

/// An answer and why it was given. Made only by its constructors, so that
/// a question carries its presence and an error its refusal.
#[derive(Debug, PartialEq, Eq)]
pub struct Verdict<F> {
    /// The answer.
    answer: Answer<F>,
    /// Why.
    reason: String,
}

impl<F> Verdict<F> {
    /// Refused, for `reason`.
    #[must_use]
    pub fn refuse(reason: impl Into<String>) -> Self {
        Self::given(Answer::Refuse, reason)
    }

    /// The person asked in `form`, `present` proving they are there.
    #[must_use]
    pub fn ask(form: F, present: Present, reason: impl Into<String>) -> Self {
        Self::given(Answer::Ask { form, present }, reason)
    }

    /// Granted for this one request.
    #[must_use]
    pub fn once(reason: impl Into<String>) -> Self {
        Self::given(Answer::Once, reason)
    }

    /// Granted.
    #[must_use]
    pub fn allow(reason: impl Into<String>) -> Self {
        Self::given(Answer::Allow, reason)
    }

    /// The verdict a fallible decision reached: its own where it reached
    /// one, a refusal naming the error whole where it failed.
    #[must_use]
    pub fn of<E: std::error::Error>(decided: Result<Self, E>) -> Self {
        decided.unwrap_or_else(|error| Self::refuse(atomos_error::said(&error)))
    }

    /// `answer`, for `reason`.
    fn given(answer: Answer<F>, reason: impl Into<String>) -> Self {
        Self {
            answer,
            reason: reason.into(),
        }
    }

    /// What it answers.
    #[must_use]
    pub fn answer(&self) -> &Answer<F> {
        &self.answer
    }

    /// Why.
    #[must_use]
    pub fn reason(&self) -> &str {
        &self.reason
    }

    /// How much it grants.
    #[must_use]
    pub fn grade(&self) -> Grade {
        match self.answer {
            Answer::Refuse => Grade::Refuse,
            Answer::Ask { .. } => Grade::Ask,
            Answer::Once => Grade::Once,
            Answer::Allow => Grade::Allow,
        }
    }

    /// The lesser of it and `other`, by [`Grade`]; itself where the two
    /// grant as much.
    #[must_use]
    pub fn least(self, other: Self) -> Self {
        if other.grade() < self.grade() {
            other
        } else {
            self
        }
    }
}

impl<F> Default for Verdict<F> {
    /// A refusal: a verdict nobody gave grants nothing.
    fn default() -> Self {
        Self::refuse("no decision was reached")
    }
}
