// SPDX-License-Identifier: Apache-2.0

//! Which of the types a link offers an object is: the one Arlington's own
//! checker, `TestGrammar`, chooses (its `recommended_link_for_object`, in
//! `TestGrammar/src/ParseObjects.cpp` of the pinned commit), ported as it
//! scores. Each type is scored by the keys -- or the elements -- of the
//! object it defines, lower better, as golf is: a key whose value is of
//! the row's type and among its possible values counts for the type, most
//! of all a `/Type`, `/Subtype`, `/S`, `/Parent` or `/TransformMethod`; a
//! value of another type or another value counts against it; a type whose
//! required keys present are all good gains for each key it matched. The
//! least score wins, the first of the link among equal ones.
//!
//! As `TestGrammar` reads it, a required key that is absent scores nothing
//! (its requirement is read only of a key that is present), and a row
//! counts as deprecated where the version it is deprecated in is the
//! file's or a later one.

use super::table::{Key, Type};
use super::{Holder, View, Walk};

/// What a row says of the value an object holds at its key or element.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Verdict {
    /// Of one of its types, and among its possible values.
    Admitted,
    /// Of one of its types, but none of its possible values.
    Refused,
    /// Of none of its types.
    Mistyped,
}

/// `TestGrammar`'s points for a key or an element `key` of an object --
/// an array's where `array` -- whose value the row judges `verdict`, the
/// row requiring it where `required`.
pub(super) fn points(key: Key, array: bool, verdict: Verdict, required: bool) -> i64 {
    let strong = matches!(key, Key::Name("Type" | "Subtype" | "S"));
    let first = array && key == Key::Index(0);
    match verdict {
        Verdict::Admitted if strong || matches!(key, Key::Name("Parent" | "TransformMethod")) => {
            -80
        }
        Verdict::Admitted if first && required => -60,
        Verdict::Admitted if first => -20,
        Verdict::Admitted if required => -10,
        Verdict::Admitted => -4,
        Verdict::Refused if strong => 10,
        Verdict::Refused if first => 7,
        Verdict::Refused => 5,
        Verdict::Mistyped if strong => 20,
        Verdict::Mistyped if first => 3,
        Verdict::Mistyped => 1,
    }
}

impl Walk<'_> {
    /// The type of `candidates` that the object `holder` is, as `TestGrammar`
    /// scores them: the first of the least score.
    pub(super) fn chosen(
        &self,
        candidates: &[&'static Type],
        holder: Holder<'_>,
    ) -> Option<&'static Type> {
        candidates
            .iter()
            .copied()
            .min_by_key(|candidate| self.score(candidate, holder))
    }

    /// `TestGrammar`'s score of `definition` for the object `holder`.
    pub(super) fn score(&self, definition: &Type, holder: Holder<'_>) -> i64 {
        let array = matches!(holder, Holder::Array(_));
        let rows = i64::try_from(definition.rows.len()).unwrap_or(i64::MAX);
        // An array as long as the type's rows, the last a wildcard's or a
        // repeating group's, scores for it.
        let whole = matches!(holder, Holder::Array(items) if items.len() == definition.rows.len())
            && definition
                .rows
                .last()
                .is_some_and(|row| matches!(row.key, Key::Any | Key::Repeat(_)));
        let mut score = if whole { -20 } else { 0 };
        let mut matched = 0;
        let mut bad = false;
        for row in definition.rows {
            let Some(found) = holder.at(row.key) else {
                continue;
            };
            matched += 1;
            let required = self.evaluate(&row.required, holder, definition) == Some(true);
            let held = self.resolved(found, true);
            let view = View::of(found, held.as_deref(), true);
            let verdict = match row
                .kinds
                .iter()
                .find(|kind| kind.window.holds(self.version) && self.matches(kind.basic, view))
            {
                None => Verdict::Mistyped,
                Some(kind) if self.possible(kind, view) => Verdict::Admitted,
                Some(_) => Verdict::Refused,
            };
            bad |= required && verdict != Verdict::Admitted;
            score += points(row.key, array, verdict, required);
            if verdict != Verdict::Mistyped
                && row
                    .deprecated
                    .is_some_and(|deprecated| deprecated >= self.version)
            {
                score += 8;
            }
        }
        if !bad {
            score -= 8 * matched;
        }
        score - 10 * matched / rows.max(1)
    }
}
