// SPDX-License-Identifier: Apache-2.0

//! What a printer says of a job (RFC 8011 section 5.3): in its answer to
//! Print-Job, which created it, and to Get-Job-Attributes, which asks
//! after it -- its number and address, its state and why, and how much of
//! it is printed. What the printer could not honour of the job's
//! attributes, which it says in the answer's unsupported-attributes group
//! with a status of `successful-ok-ignored-or-substituted-attributes`, is
//! kept with it, so that nothing substituted goes unsaid.

use crate::Unusable;
use crate::attributes;
use crate::message::{self, Message, Tag};
use crate::status::Status;

/// The attributes a job is read from, as a client asks for them in
/// `requested-attributes`.
pub const REQUESTED: [&str; 6] = [
    "job-id",
    "job-uri",
    "job-state",
    "job-state-reasons",
    "job-state-message",
    "job-impressions-completed",
];

/// A job, as its printer says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    /// Its number on the printer, 1 at least.
    pub id: i32,
    /// Its address, where the printer said it.
    pub uri: Option<String>,
    /// Its state.
    pub state: State,
    /// Why it is in its state, `none` left out.
    pub reasons: Vec<String>,
    /// What the printer says of it for a person, where anything.
    pub message: Option<String>,
    /// How many impressions are printed, where the printer says.
    pub impressions: Option<i32>,
    /// The attributes of the request the printer could not honour.
    pub ignored: Vec<String>,
    /// The status of the answer.
    pub status: Status,
}

/// A job's state (RFC 8011 section 5.3.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum State {
    /// 3: waiting to be printed.
    Pending,
    /// 4: held, until something releases it.
    Held,
    /// 5: being printed.
    Processing,
    /// 6: being printed, the printer stopped.
    Stopped,
    /// 7: cancelled.
    Cancelled,
    /// 8: aborted by the printer.
    Aborted,
    /// 9: printed.
    Completed,
}

impl State {
    /// The state of `number`; none for a number RFC 8011 gives none.
    #[must_use]
    pub fn of(number: i32) -> Option<Self> {
        match number {
            3 => Some(Self::Pending),
            4 => Some(Self::Held),
            5 => Some(Self::Processing),
            6 => Some(Self::Stopped),
            7 => Some(Self::Cancelled),
            8 => Some(Self::Aborted),
            9 => Some(Self::Completed),
            _ => None,
        }
    }

    /// Its name, as RFC 8011 writes it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Held => "pending-held",
            Self::Processing => "processing",
            Self::Stopped => "processing-stopped",
            Self::Cancelled => "canceled",
            Self::Aborted => "aborted",
            Self::Completed => "completed",
        }
    }

    /// Whether the job is over: cancelled, aborted or printed.
    #[must_use]
    pub fn is_over(self) -> bool {
        matches!(self, Self::Cancelled | Self::Aborted | Self::Completed)
    }
}

/// The job a printer's answer to Print-Job or Get-Job-Attributes,
/// `input`, says.
///
/// # Errors
///
/// [`Unusable`] where it is no IPP message, its status is no success, or
/// it lacks the job's number or state, or has one of them, its address or
/// its reasons of another type or out of range.
pub fn read(input: &[u8]) -> Result<Job, Unusable> {
    said(&message::read(input)?)
}

/// The job `message`, a printer's answer, says.
pub(crate) fn said(message: &Message) -> Result<Job, Unusable> {
    let status = attributes::done(message)?;
    let group = message.group(Tag::Job).ok_or(Unusable::Missing {
        attribute: "job-attributes-tag",
    })?;
    let id = attributes::number(group, "job-id")?.ok_or(Unusable::Missing {
        attribute: "job-id",
    })?;
    if id < 1 {
        return Err(Unusable::Invalid {
            attribute: "job-id",
        });
    }
    let state = attributes::number(group, "job-state")?
        .ok_or(Unusable::Missing {
            attribute: "job-state",
        })
        .and_then(|number| {
            State::of(number).ok_or(Unusable::Invalid {
                attribute: "job-state",
            })
        })?;
    let mut reasons = attributes::strings(group, "job-state-reasons")?;
    reasons.retain(|reason| reason != "none");
    Ok(Job {
        id,
        uri: attributes::string(group, "job-uri")?,
        state,
        reasons,
        message: attributes::string(group, "job-state-message")?,
        impressions: attributes::number(group, "job-impressions-completed")?,
        ignored: attributes::ignored(message),
        status,
    })
}

/// What an answer that creates no job -- Validate-Job's, Cancel-Job's --
/// says: the attributes the printer could not honour.
pub(crate) fn acknowledged(message: &Message) -> Result<Vec<String>, Unusable> {
    attributes::done(message)?;
    Ok(attributes::ignored(message))
}
