// SPDX-License-Identifier: Apache-2.0

//! `acknowledge` against the catalogue (Q-225, decision 0154): a held
//! finding there is, once for each subject it names where its entry has one,
//! with a reason -- a machine's file's and the project file's alike.

use super::{Anchor, Contradiction, Error, location};
use crate::schema::acknowledge::Acknowledgement;
use crate::warnings;

/// The fewest words a reason is.
const A_SENTENCE: usize = 3;

/// Check each acknowledgement the file at `path` writes.
///
/// # Errors
///
/// Returns the first [`Error::Contradiction`] found.
pub(crate) fn validate(path: &str, acknowledge: &[Acknowledgement]) -> Result<(), Error> {
    let mut seen: Vec<(&str, Option<&str>)> = Vec::new();
    for acknowledgement in acknowledge {
        let id = acknowledgement.warning.value.as_str();
        let at = anchor(
            location(&acknowledgement.warning),
            "acknowledge.warning",
            "acknowledged here",
        );
        let refused = |problem: String, remedy: &str| {
            Err(Contradiction {
                path: path.to_owned(),
                problem,
                primary: at.clone(),
                related: Vec::new(),
                remedy: remedy.to_owned(),
            }
            .at())
        };
        if let Some((_, why)) = warnings::REMOVED.iter().find(|(removed, _)| *removed == id) {
            return refused(
                format!("{id:?} is raised no more: {why}"),
                "take the acknowledgement out: there is nothing left for it to answer",
            );
        }
        let Some(entry) = warnings::entry(id) else {
            return refused(
                format!("{id:?} is no warning atomos raises"),
                "write the identifier a warning is said with, `warning[<identifier>]`; the \
                 catalogue is docs/warnings/README.md",
            );
        };
        if let Some((problem, remedy)) = unacknowledgeable(id, entry) {
            return refused(problem, remedy);
        }
        let subject = acknowledgement
            .subject
            .as_ref()
            .map(|subject| subject.value.as_str());
        match (entry.subject, &acknowledgement.subject) {
            (Some(what), None) => {
                return refused(
                    format!(
                        "{id:?} is raised once for each {what}, and the acknowledgement names none"
                    ),
                    "write `subject:` beside it, naming the one the finding is about: an \
                     acknowledgement answers its own subject's finding alone",
                );
            }
            (None, Some(written)) => {
                return Err(Contradiction {
                    path: path.to_owned(),
                    problem: format!(
                        "{id:?} is raised once at most, and has no subject to name: {:?}",
                        written.value
                    ),
                    primary: anchor(
                        location(written),
                        "acknowledge.subject",
                        "the subject written",
                    ),
                    related: Vec::new(),
                    remedy: "take `subject:` out".to_owned(),
                }
                .at());
            }
            _ => {}
        }
        if seen.contains(&(id, subject)) {
            return refused(
                match subject {
                    Some(subject) => format!("{id:?} of {subject:?} is acknowledged twice"),
                    None => format!("{id:?} is acknowledged twice"),
                },
                "keep the one with the better reason",
            );
        }
        seen.push((id, subject));
        if acknowledgement.because.value.split_whitespace().count() < A_SENTENCE {
            return Err(Contradiction {
                path: path.to_owned(),
                problem: format!(
                    "{id:?} is acknowledged without a reason: `because` is a sentence, {A_SENTENCE} \
                     words at the least"
                ),
                primary: anchor(
                    location(&acknowledgement.because),
                    "acknowledge.because",
                    "the reason",
                ),
                related: Vec::new(),
                remedy: "say why the configuration is right anyway, so that whoever reads it next \
                         knows"
                    .to_owned(),
            }
            .at());
        }
    }
    Ok(())
}

/// Why `entry`, written as `id`, cannot be acknowledged, and what to do
/// instead -- none for a held finding, the one kind an acknowledgement is
/// for (decision 0154).
fn unacknowledgeable(id: &str, entry: &warnings::Entry) -> Option<(String, &'static str)> {
    match entry.kind {
        warnings::Kind::Held => None,
        warnings::Kind::Information => Some((
            format!(
                "{id:?} cannot be acknowledged: it is information, which says what a command did \
                 and holds nothing"
            ),
            "take the acknowledgement out: there is nothing to answer",
        )),
        warnings::Kind::Operational => Some((
            format!(
                "{id:?} cannot be acknowledged: it is about the operation -- {} -- not about the \
                 configuration's described state, which alone an acknowledgement is for \
                 (decision 0154)",
                entry.category
            ),
            "mend what it says -- its page, docs/warnings/<identifier>.md, says how; it is \
             recorded and shown, and holds nothing",
        )),
        warnings::Kind::Refused => Some((
            format!("{id:?} cannot be acknowledged: it is an error"),
            "mend what it says -- its page, docs/warnings/<identifier>.md, says how",
        )),
    }
}

fn anchor(location: crate::error::Location, field: &str, note: &str) -> Anchor {
    Anchor {
        location,
        field: field.to_owned(),
        note: note.to_owned(),
    }
}
