// SPDX-License-Identifier: Apache-2.0

//! A rule's cases, never none (decision 0279; cioneworld §4.3 item 13).
//!
//! [`Cases`] lives in a module of its own so that its one field is private
//! to this module alone: a rule module, a sibling of this one, reaches a
//! list only through [`Cases::of`], which refuses an empty one, and never
//! writes the field around it.

/// A rule's cases, of one kind, never none: [`Cases::of`] refuses an empty
/// list, and since every rule is a constant, a rule without a breaker, a
/// passer, or a breaker without what it expects is no rule the build makes
/// -- the compiler says so where the list is written. The list is reached
/// only through [`Cases::of`], so that no other way builds an empty one.
///
/// ```compile_fail,E0080
/// use atomos_conformance::{Case, Cases};
///
/// const NONE: Cases<Case> = Cases::of(&[]);
/// let _ = NONE;
/// ```
///
/// A list of one case and more is taken:
///
/// ```
/// use atomos_conformance::{Case, Cases};
///
/// const ONE: Cases<Case> = Cases::of(&[Case { name: "empty", files: &[], links: &[] }]);
/// assert_eq!(ONE.all().len(), 1);
/// assert_eq!(ONE.first().name, "empty");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cases<T: 'static> {
    cases: &'static [T],
}

impl<T> Cases<T> {
    /// `cases`, which may not be empty.
    ///
    /// # Panics
    ///
    /// Where `cases` is empty -- in a constant, when the crate compiles.
    #[must_use]
    pub const fn of(cases: &'static [T]) -> Self {
        assert!(
            !cases.is_empty(),
            "a rule's cases are never none: write the case that shows it"
        );
        Self { cases }
    }

    /// Every case, in the order written: one at least.
    #[must_use]
    pub const fn all(self) -> &'static [T] {
        self.cases
    }

    /// The first case, which there always is.
    #[must_use]
    pub const fn first(self) -> &'static T {
        &self.cases[0]
    }
}

#[cfg(test)]
mod tests {
    use super::Cases;
    use crate::Case;

    /// Verifies: REQ-CI-21. Technique: boundary -- no case, one case.
    /// Oracle: specification (cioneworld §4.3 item 13): a list of cases is
    /// never empty -- refused when it is built, at run time as at compile
    /// time -- and its first case is the first written.
    #[test]
    fn a_list_of_cases_is_never_empty_and_keeps_its_order() {
        let none: &'static [Case] = &[];
        let refused = std::panic::catch_unwind(|| Cases::of(none));
        let panic = refused.expect_err("an empty list is refused");
        assert_eq!(
            panic.downcast_ref::<&str>(),
            Some(&"a rule's cases are never none: write the case that shows it")
        );
        let two: &'static [Case] = &[
            Case {
                name: "first",
                files: &[],
                links: &[],
            },
            Case {
                name: "second",
                files: &[],
                links: &[],
            },
        ];
        let cases = Cases::of(two);
        assert_eq!((cases.first().name, cases.all().len()), ("first", 2));
        assert_eq!(cases.all()[1].name, "second");
    }
}
