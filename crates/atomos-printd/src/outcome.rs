// SPDX-License-Identifier: Apache-2.0

//! A job's outcome as the journal records it, once the job is over (Q-366:
//! every job logged): one line of fields in a fixed order, each a name and
//! its value, so that a reader -- a person, `journalctl --grep`, the
//! shipper's parser -- finds each by its name.
//!
//! The fields are what research `print-service.md` section 5 names worth
//! keeping: the job's UUID, the account it was printed for -- the one the
//! kernel named, never what the request said --, the printer, the
//! document's format, the impressions its printer counted, and the final
//! state and why. A value is written as it is where it holds no white
//! space, no control character, no `"` and no `\`, and quoted where it
//! does: `"` and `\` escaped by a `\`, a control character written as
//! `\u{..}` with its code point in hexadecimal. So a line reads back into
//! its fields whatever a printer or a request put into a value, and no
//! value forges a field of its own or ends the line early.
//!
//! The entry carries each value as a field of its own as well
//! ([`fields`]), which journald keeps and the shipper sends as it is: a
//! reader of the journal finds the job by its fields, unquoted, and a
//! person reads the line.

use std::fmt::Write as _;

use atomos_journal::entry::FieldName;
use atomos_journal::field::{Field, Personal, Technical};

use crate::jobs::{Job, State};

/// The field of the job's number.
pub const JOB: FieldName = FieldName::new("ATOMOS_PRINT_JOB");

/// The field of the job's UUID.
pub const JOB_UUID: FieldName = FieldName::new("ATOMOS_PRINT_JOB_UUID");

/// The field of the account the job was printed for.
pub const USER: FieldName = FieldName::new("ATOMOS_PRINT_USER");

/// The field of the printer, by its name on this machine.
pub const PRINTER: FieldName = FieldName::new("ATOMOS_PRINTER");

/// The field of the document's format.
pub const FORMAT: FieldName = FieldName::new("ATOMOS_PRINT_FORMAT");

/// The field of the impressions the printer counted, or `unknown`.
pub const IMPRESSIONS: FieldName = FieldName::new("ATOMOS_PRINT_IMPRESSIONS");

/// The field of the job's final state, as IPP names it.
pub const STATE: FieldName = FieldName::new("ATOMOS_PRINT_STATE");

/// The field of why it ended.
pub const REASON: FieldName = FieldName::new("ATOMOS_PRINT_REASON");

/// Each value of `job`'s outcome, in the line's order: its name in the
/// line, and its field: the account, and the printer by the name its
/// owner gave it, personal detail; the rest technical.
fn values(job: &Job) -> [(&'static str, Field); 7] {
    let impressions = job
        .impressions
        .map_or_else(|| "unknown".to_owned(), |count| count.to_string());
    let why = match &job.state {
        State::Aborted(why) => why.clone(),
        other => other.reason().to_owned(),
    };
    [
        ("job-uuid", Field::new(JOB_UUID, &Technical(&job.uuid))),
        ("user", Field::new(USER, &Personal(&job.account))),
        ("printer", Field::new(PRINTER, &Personal(&job.printer))),
        ("format", Field::new(FORMAT, &Technical(&job.format))),
        (
            "impressions",
            Field::new(IMPRESSIONS, &Technical(&impressions)),
        ),
        ("state", Field::new(STATE, &Technical(job.state.word()))),
        ("reason", Field::new(REASON, &Technical(&why))),
    ]
}

/// The line that records `job`'s outcome.
#[must_use]
pub fn line(job: &Job) -> String {
    let mut line = format!("job {} is over:", job.id);
    for (name, field) in values(job) {
        let _ = write!(line, " {name}={}", quoted(field.value()));
    }
    line
}

/// The fields of the entry that records `job`'s outcome: its number, then
/// each value of [`line()`], in its order, as it is.
#[must_use]
pub fn fields(job: &Job) -> Vec<Field> {
    std::iter::once(Field::new(JOB, &job.id))
        .chain(values(job).into_iter().map(|(_, field)| field))
        .collect()
}

/// `value` as a field holds it: as it is, or quoted.
#[must_use]
pub fn quoted(value: &str) -> String {
    let plain = |character: char| {
        !character.is_whitespace() && !character.is_control() && !matches!(character, '"' | '\\')
    };
    if !value.is_empty() && value.chars().all(plain) {
        return value.to_owned();
    }
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('"');
    for character in value.chars() {
        if character.is_control() {
            let _ = write!(quoted, "\\u{{{:x}}}", u32::from(character));
            continue;
        }
        if matches!(character, '"' | '\\') {
            quoted.push('\\');
        }
        quoted.push(character);
    }
    quoted.push('"');
    quoted
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{fields, line, quoted};
    use crate::jobs::{Job, State};

    /// A job over in `state`, named `name`.
    fn job(state: State, name: &str) -> Job {
        Job {
            id: 12,
            uuid: "urn:uuid:00000000-0000-4000-8000-000000000001".to_owned(),
            printer: "office".to_owned(),
            account: "alice".to_owned(),
            uid: 1000,
            name: name.to_owned(),
            format: "application/pdf".to_owned(),
            copies: 1,
            sides: None,
            colour_mode: None,
            media: None,
            state,
            message: None,
            impressions: Some(3),
            attempts: 0,
            sendings: 0,
            withdrawn: false,
            hold: false,
            created: std::time::Instant::now(),
            processing: None,
            completed: None,
            size: 0,
        }
    }

    /// `quoted` read back: a field's value as written, unquoted.
    fn unquoted(field: &str) -> String {
        let Some(inner) = field
            .strip_prefix('"')
            .and_then(|rest| rest.strip_suffix('"'))
        else {
            return field.to_owned();
        };
        let mut value = String::new();
        let mut characters = inner.chars();
        while let Some(character) = characters.next() {
            if character != '\\' {
                value.push(character);
                continue;
            }
            match characters.next() {
                Some('u') => {
                    let code: String = characters
                        .by_ref()
                        .skip(1)
                        .take_while(|&digit| digit != '}')
                        .collect();
                    let point = u32::from_str_radix(&code, 16).unwrap();
                    value.push(char::from_u32(point).unwrap());
                }
                escaped => value.extend(escaped),
            }
        }
        value
    }

    /// Verifies: Q-366.
    ///
    /// Every job logged: its UUID, the account, the
    /// printer, the format, the impressions, the final state and why.
    /// Technique: equivalence partitioning of the final states. Oracle:
    /// the fields research `print-service.md` section 5 names, in order.
    #[test]
    fn a_job_s_outcome_names_each_field_once_in_order() {
        assert_eq!(
            line(&job(State::Completed, "Report")),
            "job 12 is over: job-uuid=urn:uuid:00000000-0000-4000-8000-000000000001 user=alice \
             printer=office format=application/pdf impressions=3 state=completed \
             reason=job-completed-successfully"
        );
        let mut unknown = job(
            State::Aborted("its printer said \"jammed\"".to_owned()),
            "Report",
        );
        unknown.impressions = None;
        assert!(line(&unknown).ends_with(
            "impressions=unknown state=aborted reason=\"its printer said \\\"jammed\\\"\""
        ));
        assert!(
            line(&job(State::Cancelled, "x"))
                .ends_with("state=canceled reason=job-canceled-by-user")
        );
        assert_eq!(quoted(""), "\"\"");
        assert_eq!(quoted("a\\b"), "\"a\\\\b\"");
    }

    /// Verifies: Q-366 and decision 0256 (a job's outcome carries each
    /// value as a field of its own, which a reader finds unquoted).
    /// Technique: equivalence partitioning -- a value as it is, one the
    /// line quotes. Oracle: the values of the job, in the line's order.
    #[test]
    fn a_job_s_outcome_carries_each_value_as_a_field() {
        let mut aborted = job(
            State::Aborted("its printer said \"jammed\"".to_owned()),
            "x",
        );
        aborted.impressions = None;
        let fields: Vec<(String, String)> = fields(&aborted)
            .iter()
            .map(|field| (field.name().word().to_owned(), field.value().to_owned()))
            .collect();
        assert_eq!(
            fields,
            [
                ("ATOMOS_PRINT_JOB", "12"),
                (
                    "ATOMOS_PRINT_JOB_UUID",
                    "urn:uuid:00000000-0000-4000-8000-000000000001"
                ),
                ("ATOMOS_PRINT_USER", "alice"),
                ("ATOMOS_PRINTER", "office"),
                ("ATOMOS_PRINT_FORMAT", "application/pdf"),
                ("ATOMOS_PRINT_IMPRESSIONS", "unknown"),
                ("ATOMOS_PRINT_STATE", "aborted"),
                ("ATOMOS_PRINT_REASON", "its printer said \"jammed\""),
            ]
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
        );
    }

    /// Verifies: no value forges a field or ends the line (a job's name
    /// and a printer's message are the caller's and the printer's words).
    /// Technique: error guessing -- a newline, a tab and a field of its
    /// own in a printer's message. Oracle: one line, the forged field
    /// inside the quoted reason, the controls written as code points.
    #[test]
    fn a_value_with_controls_forges_no_field() {
        let forged = line(&job(
            State::Aborted("jammed\n\tstate=completed".to_owned()),
            "Report",
        ));
        assert_eq!(forged.lines().count(), 1);
        assert!(forged.ends_with("state=aborted reason=\"jammed\\u{a}\\u{9}state=completed\""));
        assert_eq!(quoted("tab\there"), "\"tab\\u{9}here\"");
        assert_eq!(quoted("\u{a0}"), "\"\u{a0}\"");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: the line reads back into its fields whatever a value
        /// holds. Technique: property, round trip. Oracle: the value.
        #[test]
        fn any_value_quoted_reads_back_as_itself(value in "(\\PC|\\p{Cc}){0,40}") {
            let field = quoted(&value);
            prop_assert!(!field.is_empty());
            prop_assert_eq!(unquoted(&field), value);
        }
    }
}
