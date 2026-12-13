// SPDX-License-Identifier: Apache-2.0

//! `acknowledge` against the catalogue (Q-225): a warning there is, one a
//! configuration may acknowledge, once, with a reason -- a machine's file's
//! and the project file's alike.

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
    let mut seen: Vec<&str> = Vec::new();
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
        if entry.category == warnings::Category::Notice {
            return refused(
                format!(
                    "{id:?} cannot be acknowledged: it is a notice, which says what the build \
                     did and warns of nothing"
                ),
                "take the acknowledgement out: there is nothing to answer",
            );
        }
        if !entry.acknowledgeable {
            return refused(
                format!(
                    "{id:?} cannot be acknowledged: it is about {}, not about the configuration",
                    entry.category
                ),
                "mend what it warns of -- its page, docs/warnings/<identifier>.md, says how",
            );
        }
        if seen.contains(&id) {
            return refused(
                format!("{id:?} is acknowledged twice"),
                "keep the one with the better reason",
            );
        }
        seen.push(id);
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

fn anchor(location: crate::error::Location, field: &str, note: &str) -> Anchor {
    Anchor {
        location,
        field: field.to_owned(),
        note: note.to_owned(),
    }
}
