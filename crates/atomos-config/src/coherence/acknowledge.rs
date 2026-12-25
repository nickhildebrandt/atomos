// SPDX-License-Identifier: Apache-2.0

//! `acknowledge` against the catalogue (Q-225, decision 0154): a held
//! finding there is, once for each subject it names where its entry has one,
//! with a reason -- a machine's file's and the project file's alike.

use atomos_vault::administrator::Day;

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
        bound(path, (id, entry), acknowledgement)?;
    }
    Ok(())
}

/// A declared cryptographic exception's review day (Q-412): an
/// acknowledgement of one of [`warnings::DECLARED_EXCEPTIONS`] names its
/// last day, `expires`, at most a year after `today` -- after it the finding
/// holds the build again until the acknowledgement is renewed, while a
/// machine built before keeps what it was built with. Its day, where
/// written, is one ([`bound`]).
fn reviewed(
    path: &str,
    (id, entry): (&str, &atomos_catalogue::Entry),
    acknowledgement: &Acknowledgement,
    today: Day,
) -> Result<(), Error> {
    if !warnings::declared_exception(entry) {
        return Ok(());
    }
    let latest = today.years_later(1);
    let (location, found) = match (&acknowledgement.expires, acknowledgement.last_day()) {
        (None, _) => (location(&acknowledgement.warning), "nothing".to_owned()),
        (Some(written), Some(day)) if day > latest => {
            (location(written), format!("{:?}", written.value))
        }
        _ => return Ok(()),
    };
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location,
        field: "acknowledge.expires".to_owned(),
        problem: format!(
            "{id:?} is a declared cryptographic exception, acknowledged until a review day at \
             most a year ahead (Q-412)"
        ),
        expected: format!("a last day, YYYY-MM-DD, {latest} at the latest"),
        found,
        remedy: format!(
            "write `expires:` beside it, a day by {latest}: the day the exception is looked at \
             again -- whether what it answers still holds -- and the acknowledgement renewed"
        ),
    }
    .at())
}

/// What binds `acknowledgement` of `entry`, written as `id`, to its facts
/// and its time, refused as a value where it does not read (decision 0282,
/// E1): a digest is SHA-256's, as the refusal of its finding says it to
/// copy, and a last day is a day. A finding of the hardware is acknowledged
/// for no facts and no time: the installer's record carries the reason
/// alone, which every later reader -- `atomos doctor`, an update -- holds the
/// machine to as it is. A declared cryptographic exception names its review
/// day ([`reviewed`]).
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
    if let Some(digest) = &acknowledgement.digest {
        if hardware {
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
        let read = digest.value.len() == DIGEST_DIGITS
            && digest
                .value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
        if !read {
            return refused(
                digest,
                "acknowledge.digest",
                (
                    format!("{id:?} is acknowledged for a digest that is none"),
                    "a digest is 64 lower-case hexadecimal digits, as the refusal of the finding \
                     says it",
                ),
                "copy the digest the refusal of the finding says, or take `digest:` out",
            );
        }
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
    reviewed(
        path,
        (id, entry),
        acknowledgement,
        Day::of(std::time::SystemTime::now()),
    )
}

/// How many hexadecimal digits a SHA-256 digest is.
const DIGEST_DIGITS: usize = 64;

/// Why `entry`, written as `id`, cannot be acknowledged, and what to do
/// instead -- none for a held finding, the one kind an acknowledgement is
/// for (decision 0154).
fn unacknowledgeable(id: &str, entry: &atomos_catalogue::Entry) -> Option<(String, &'static str)> {
    match entry.kind {
        atomos_catalogue::Kind::Held => None,
        atomos_catalogue::Kind::Information => Some((
            format!(
                "{id:?} cannot be acknowledged: it is information, which says what a command did \
                 and holds nothing"
            ),
            "take the acknowledgement out: there is nothing to answer",
        )),
        atomos_catalogue::Kind::Operational => Some((
            format!(
                "{id:?} cannot be acknowledged: it is about the operation -- {} -- not about the \
                 configuration's described state, which alone an acknowledgement is for \
                 (decision 0154)",
                entry.category
            ),
            "mend what it says -- its page under docs/warnings/ says how; it is recorded and \
             shown, and holds nothing",
        )),
        atomos_catalogue::Kind::Refused => Some((
            format!("{id:?} cannot be acknowledged: it is an error"),
            "mend what it says -- its page, docs/warnings/<identifier>.md, says how",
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

#[cfg(test)]
mod tests {
    use atomos_vault::administrator::Day;
    use atomos_yaml::Spanned;

    use super::{Error, reviewed};
    use crate::schema::acknowledge::Acknowledgement;
    use crate::warnings;

    fn written(value: &str) -> Spanned<String> {
        Spanned::new(
            value.to_owned(),
            atomos_text_location::Location::new(3, 5, 0),
        )
    }

    /// An acknowledgement of `entry`, until `expires` where it names one.
    fn until(entry: &atomos_catalogue::Entry, expires: Option<&str>) -> Acknowledgement {
        Acknowledgement {
            warning: written(entry.id),
            subject: Some(written("dynupdate.no-ip.com")),
            digest: None,
            because: written("the provider speaks nothing newer"),
            expires: expires.map(written),
            signers: Vec::new(),
            proposed_by: None,
        }
    }

    /// What `reviewed` says of `acknowledgement` on `today`: none, or the
    /// field, what was found and what was expected.
    fn judged(
        acknowledgement: &Acknowledgement,
        entry: &atomos_catalogue::Entry,
        today: &str,
    ) -> Option<(String, String, String)> {
        let today: Day = today.parse().expect("a day");
        match reviewed("gw.yaml", (entry.id, entry), acknowledgement, today) {
            Ok(()) => None,
            Err(Error::Invalid(refused)) => Some((refused.field, refused.found, refused.expected)),
            Err(other) => panic!("refused as a value: {other:?}"),
        }
    }

    /// Requirement: Q-412 -- a declared cryptographic exception names a
    /// review day at most a year ahead. Technique: boundary values of the
    /// day (a year on, a day past it, none), the year's end from a leap
    /// day, and an entry that is no such exception. Oracle: the owner's
    /// words, a year read as the calendar's (2028-02-29 to 2029-02-28).
    #[test]
    fn a_declared_tls_1_2_names_a_review_day_within_a_year_of_today() {
        let entry = &warnings::TLS_1_2_ALONE;
        assert_eq!(
            judged(&until(entry, Some("2027-12-25")), entry, "2026-12-25"),
            None
        );
        assert_eq!(
            judged(&until(entry, Some("2026-01-01")), entry, "2026-12-25"),
            None
        );
        let expected = "a last day, YYYY-MM-DD, 2027-12-25 at the latest".to_owned();
        assert_eq!(
            judged(&until(entry, Some("2027-12-26")), entry, "2026-12-25"),
            Some((
                "acknowledge.expires".to_owned(),
                "\"2027-12-26\"".to_owned(),
                expected.clone()
            ))
        );
        assert_eq!(
            judged(&until(entry, None), entry, "2026-12-25"),
            Some((
                "acknowledge.expires".to_owned(),
                "nothing".to_owned(),
                expected
            ))
        );
        assert_eq!(
            judged(&until(entry, Some("2029-02-28")), entry, "2028-02-29"),
            None
        );
        assert!(judged(&until(entry, Some("2029-03-01")), entry, "2028-02-29").is_some());
        // Any other finding is bound to no review day.
        let other = &warnings::CLIENTS_NOT_ISOLATED;
        assert_eq!(judged(&until(other, None), other, "2026-12-25"), None);
        assert_eq!(
            judged(&until(other, Some("2099-01-01")), other, "2026-12-25"),
            None
        );
    }
}
