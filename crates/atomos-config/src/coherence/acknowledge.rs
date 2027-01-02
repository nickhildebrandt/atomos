// SPDX-License-Identifier: Apache-2.0

//! `acknowledge` against the catalogue (Q-225, decision 0154): a held
//! finding there is, once for each subject it names where its entry has one,
//! with a reason -- a machine's file's and the project file's alike.

use super::{Anchor, Contradiction, Error, location};
use crate::schema::acknowledge::Acknowledgement;
use crate::schema::text::{self, TextField};
use crate::warnings;

/// The fewest words a reason is.
const A_SENTENCE: usize = 3;

/// Check each acknowledgement the file at `path` writes.
///
/// # Errors
///
/// Returns the first [`Error::Contradiction`] found, or the
/// [`Error::Invalid`] of a reason that holds a secret ([`text::read`]).
pub(crate) fn validate(path: &str, acknowledge: &[Acknowledgement]) -> Result<(), Error> {
    let mut seen: Vec<(&str, Option<&str>)> = Vec::new();
    for acknowledgement in acknowledge {
        let because = text::read(path, TextField::Acknowledgement, &acknowledgement.because)?;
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
            let (problem, remedy) = unknown(id);
            return refused(problem, &remedy);
        };
        if let Some((problem, remedy)) = unacknowledgeable(id, entry) {
            return refused(problem, &remedy);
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
        proposed(path, acknowledgement)?;
        if because.split_whitespace().count() < A_SENTENCE {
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
        bound(path, (id, entry), acknowledgement)?;
    }
    Ok(())
}

/// `acknowledgement` as the person wrote it, not as atomos proposed it:
/// its reason and its last day, where it names one, each refused as a value
/// where it is still the placeholder a refusal's block to copy holds
/// ([`warnings::BECAUSE_PROPOSED`], [`warnings::EXPIRES_PROPOSED`]) -- so that
/// a block pasted unedited is refused at the placeholder's line, never taken
/// as a reason or read as a day.
fn proposed(path: &str, acknowledgement: &Acknowledgement) -> Result<(), Error> {
    let placeholders = [
        (
            Some(&acknowledgement.because),
            "acknowledge.because",
            warnings::BECAUSE_PROPOSED,
            (
                "a sentence saying why the configuration is right anyway",
                "write your reason in its place: whoever reads the file next learns from it why \
                 the finding is accepted",
            ),
        ),
        (
            acknowledgement.expires.as_ref(),
            "acknowledge.expires",
            warnings::EXPIRES_PROPOSED,
            (
                "the last day it answers, YYYY-MM-DD",
                "write the last day it answers, `expires: 2027-06-30`: from the day after, the \
                 finding holds again",
            ),
        ),
    ];
    for (written, field, placeholder, (expected, remedy)) in placeholders {
        if let Some(written) = written.filter(|written| written.value == placeholder) {
            return Err(crate::error::Invalid {
                path: path.to_owned(),
                location: location(written),
                field: field.to_owned(),
                problem: crate::diagnostic::PLACEHOLDER_LEFT_IN.to_owned(),
                expected: expected.to_owned(),
                found: format!("{:?}", written.value),
                remedy: remedy.to_owned(),
            }
            .at());
        }
    }
    Ok(())
}

/// What binds `acknowledgement` of `entry`, written as `id`, to its facts
/// and its time, refused as a value where it does not read (decision 0282,
/// E1): a last day is a day. A digest that is none answers nothing, and the
/// refusal of its finding names the one to write
/// ([`crate::schema::acknowledge::Lapse::Undigestible`]). A finding of the
/// hardware is acknowledged for no facts and no time: the installer's record
/// carries the reason alone, which every later reader -- `atomos doctor`, an
/// update -- holds the machine to as it is.
fn bound(
    path: &str,
    (id, entry): (&str, &atomos_catalogue::Entry),
    acknowledgement: &Acknowledgement,
) -> Result<(), Error> {
    let refused = |written: &atomos_yaml::Spanned<String>,
                   field: &str,
                   (problem, expected): (String, &str),
                   remedy: &str| {
        Err(crate::error::Invalid {
            path: path.to_owned(),
            location: location(written),
            field: field.to_owned(),
            problem,
            expected: expected.to_owned(),
            found: format!("{:?}", written.value),
            remedy: remedy.to_owned(),
        }
        .at())
    };
    let hardware = entry.known == atomos_catalogue::Known::Hardware;
    if let Some(digest) = &acknowledgement.digest
        && hardware
    {
        return refused(
            digest,
            "acknowledge.digest",
            (
                format!("{id:?} is a finding of the hardware, acknowledged for no digest"),
                "no digest: the installer's record keeps the reason alone",
            ),
            "take `digest:` out",
        );
    }
    if let Some(expires) = &acknowledgement.expires {
        if hardware {
            return refused(
                expires,
                "acknowledge.expires",
                (
                    format!("{id:?} is a finding of the hardware, acknowledged for no time"),
                    "no last day: the installer's record keeps the reason alone",
                ),
                "take `expires:` out",
            );
        }
        if acknowledgement.last_day().is_none() {
            return refused(
                expires,
                "acknowledge.expires",
                (
                    format!("{id:?} is acknowledged until a day that is none"),
                    "a last day written YYYY-MM-DD",
                ),
                "write the last day it answers, `expires: 2027-06-30`",
            );
        }
    }
    Ok(())
}

/// Why `id`, which no entry of the catalogue is, cannot be acknowledged,
/// and what to write instead: where every identifier is listed.
fn unknown(id: &str) -> (String, String) {
    (
        format!("{id:?} is no warning atomos raises"),
        format!(
            "write the identifier a warning is said with, `warning[<identifier>]`; the manual \
             lists every one, {}",
            atomos_output::warnings_index()
        ),
    )
}
/// Why `entry`, written as `id`, cannot be acknowledged, and what to do
/// instead -- none for a held finding, the one kind an acknowledgement is
/// for (decision 0154).
fn unacknowledgeable(id: &str, entry: &atomos_catalogue::Entry) -> Option<(String, String)> {
    match entry.kind {
        atomos_catalogue::Kind::Held => None,
        atomos_catalogue::Kind::Information => Some((
            format!(
                "{id:?} cannot be acknowledged: it is information, which says what a command did \
                 and holds nothing"
            ),
            "take the acknowledgement out: there is nothing to answer".to_owned(),
        )),
        atomos_catalogue::Kind::Operational => Some((
            format!(
                "{id:?} cannot be acknowledged: it is about the operation -- {} -- not about the \
                 configuration's described state, which alone an acknowledgement is for \
                 (decision 0154)",
                entry.category
            ),
            format!(
                "mend what it says -- its page says how, {}; it is recorded and shown, and holds \
                 nothing",
                atomos_output::warning_page(id)
            ),
        )),
        atomos_catalogue::Kind::Refused => Some((
            format!("{id:?} cannot be acknowledged: it is an error"),
            format!(
                "mend what it says -- its page says how, {}",
                atomos_output::warning_page(id)
            ),
        )),
    }
}

fn anchor(location: crate::error::Location, field: &str, note: &str) -> Anchor {
    Anchor {
        file: None,
        location,
        field: field.to_owned(),
        note: note.to_owned(),
    }
}
