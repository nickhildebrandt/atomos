// SPDX-License-Identifier: Apache-2.0

//! A job whose printer's answer was lost ([`State::Doubted`]): what its
//! printer's word of it says of whether it was printed, and so what the
//! service does next. Nothing is sent a second time by guess: a job is sent
//! again only where its printer says it printed none of it, and held for
//! its owner where its printer may have printed it and cannot say more.
//!
//! What a printer says is read as RFC 8011 has it: a job whose document is
//! not whole yet says `job-incoming` or `job-data-insufficient` (section
//! 5.3.8); one in `pending` or `pending-held` has not begun to be processed
//! (section 5.3.7); `time-at-processing` is `no-value` for a job never
//! processed (section 5.3.14.2). A job waiting for its document is
//! cancelled, and asked after again, before the job is sent again, so that
//! nothing of it can print later.
//!
//! A job its printer ended for a person -- `job-canceled-at-device`, or
//! `job-canceled-by-operator` (section 5.3.8) -- ends so: a person's word is
//! not overridden by sending it again.
//!
//! [`State::Doubted`]: crate::jobs::State::Doubted

use atomos_ipp::job::{Job, State};

/// What the service does with a job whose printer's answer was lost.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Its printer has its document whole, or printed it: it is followed as
    /// the job its printer numbers so.
    Taken(i32),
    /// Its printer is still receiving a document of it, which it began to
    /// process: it is asked again.
    Unsettled,
    /// A person cancelled it at its printer, at the printer or as its
    /// operator: it ends so, never sent again over their word.
    CancelledThere,
    /// Its printer may have printed it, or a part of it, and can say no
    /// more: it is held for its owner.
    Doubtful(Doubt),
    /// Its printer holds the job numbered so, waiting for a document it has
    /// not begun to process: cancelled there, and asked after again -- sent
    /// again once its printer says it ended before it began, as it may have
    /// begun between the two.
    Withdrawn(i32),
    /// Its printer ended the job numbered so before it began to process it:
    /// it is sent again.
    Unprinted(i32),
}

/// Why its printer may have printed a job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Doubt {
    /// Its printer knows no such job: it may have printed it and forgotten
    /// it since, or lost it with its power.
    Unknown,
    /// Its printer ended it after it began to process it.
    Begun,
    /// Its printer ended it, and says not whether it began to process it.
    Unsaid,
}

impl Doubt {
    /// What it says of the job's printer, to follow its name.
    #[must_use]
    pub fn said(self) -> &'static str {
        match self {
            Self::Unknown => "knows no such job: it may have printed it and forgotten it since",
            Self::Begun => "ended it after it began to print it",
            Self::Unsaid => "ended it, and says not whether it began to print it",
        }
    }
}

/// What the jobs `found` -- those of its printer that are the job's: the
/// one its printer numbered as it, or those listed under the name it was
/// sent under -- say of a job whose printer's answer was lost. The most
/// telling word wins: a job taken over one still receiving, that over one
/// cancelled there, that over a doubt, and a doubt over one printed not at
/// all.
#[must_use]
pub fn judged(found: &[Job]) -> Verdict {
    found
        .iter()
        .map(judged_one)
        .min_by_key(rank)
        .unwrap_or(Verdict::Doubtful(Doubt::Unknown))
}

/// What the one job `job` says.
fn judged_one(job: &Job) -> Verdict {
    let awaiting = job
        .reasons
        .iter()
        .any(|reason| reason == "job-incoming" || reason == "job-data-insufficient");
    match job.state {
        State::Completed => Verdict::Taken(job.id),
        State::Pending | State::Held | State::Processing | State::Stopped if !awaiting => {
            Verdict::Taken(job.id)
        }
        State::Pending | State::Held => Verdict::Withdrawn(job.id),
        State::Processing | State::Stopped => Verdict::Unsettled,
        State::Cancelled
            if job.reasons.iter().any(|reason| {
                reason == "job-canceled-at-device" || reason == "job-canceled-by-operator"
            }) =>
        {
            Verdict::CancelledThere
        }
        State::Cancelled | State::Aborted => match job.began {
            Some(false) => Verdict::Unprinted(job.id),
            Some(true) => Verdict::Doubtful(Doubt::Begun),
            None => Verdict::Doubtful(Doubt::Unsaid),
        },
    }
}

/// How telling `verdict` is: the least, the most.
fn rank(verdict: &Verdict) -> u8 {
    match verdict {
        Verdict::Taken(_) => 0,
        Verdict::Unsettled => 1,
        Verdict::CancelledThere => 2,
        Verdict::Doubtful(_) => 3,
        Verdict::Withdrawn(_) => 4,
        Verdict::Unprinted(_) => 5,
    }
}

#[cfg(test)]
mod tests {
    use atomos_ipp::job::{Job, State};
    use atomos_ipp::status::Status;

    use super::{Doubt, Verdict, judged};

    /// A job numbered `id` in `state` for `reasons`, its processing begun
    /// as `began` says.
    fn job(id: i32, state: State, reasons: &[&str], began: Option<bool>) -> Job {
        Job {
            id,
            uri: None,
            name: None,
            state,
            reasons: reasons.iter().map(|reason| (*reason).to_owned()).collect(),
            message: None,
            impressions: None,
            began,
            ignored: Vec::new(),
            status: Status::OK,
        }
    }

    /// Verifies: REQ-PRINT-123 (a job whose printer's answer was lost is sent
    /// again only where its printer says it printed none of it: ended
    /// before it was processed, or waiting for a document it has not begun
    /// to process, which is cancelled first; followed where its printer has
    /// its document whole; asked again while its printer still receives a
    /// document it began to process; held where it may have printed it).
    /// Technique: decision table -- each state of RFC 8011 by whether its
    /// document is whole and whether it began. Oracle: RFC 8011 sections
    /// 5.3.7, 5.3.8 and 5.3.14.2.
    #[test]
    fn each_word_of_a_printer_is_judged_as_rfc_8011_reads_it() {
        let incoming = ["job-incoming", "job-data-insufficient"];
        for (found, verdict) in [
            (job(4, State::Completed, &[], Some(true)), Verdict::Taken(4)),
            (
                job(4, State::Pending, &["job-queued"], None),
                Verdict::Taken(4),
            ),
            (
                job(4, State::Processing, &[], Some(true)),
                Verdict::Taken(4),
            ),
            (
                job(4, State::Stopped, &["media-jam"], Some(true)),
                Verdict::Taken(4),
            ),
            (job(4, State::Held, &[], None), Verdict::Taken(4)),
            (
                job(4, State::Held, &incoming, Some(false)),
                Verdict::Withdrawn(4),
            ),
            (
                job(4, State::Pending, &["job-data-insufficient"], None),
                Verdict::Withdrawn(4),
            ),
            (
                job(4, State::Processing, &["job-incoming"], Some(true)),
                Verdict::Unsettled,
            ),
            (
                job(4, State::Stopped, &incoming, Some(true)),
                Verdict::Unsettled,
            ),
            (
                job(4, State::Aborted, &["submission-interrupted"], Some(false)),
                Verdict::Unprinted(4),
            ),
            (
                job(4, State::Cancelled, &["job-canceled-by-user"], Some(false)),
                Verdict::Unprinted(4),
            ),
            (
                job(
                    4,
                    State::Cancelled,
                    &["job-canceled-by-operator"],
                    Some(false),
                ),
                Verdict::CancelledThere,
            ),
            (
                job(4, State::Aborted, &["submission-interrupted"], Some(true)),
                Verdict::Doubtful(Doubt::Begun),
            ),
            (
                job(4, State::Aborted, &[], None),
                Verdict::Doubtful(Doubt::Unsaid),
            ),
            (
                job(4, State::Cancelled, &["job-canceled-at-device"], Some(true)),
                Verdict::CancelledThere,
            ),
        ] {
            assert_eq!(judged(std::slice::from_ref(&found)), verdict, "{found:?}");
        }
    }

    /// Verifies: REQ-PRINT-123 (a printer that knows no job of it may have
    /// printed it: held; of several jobs under its name, the most telling
    /// word wins). Technique: equivalence partitioning -- none, and pairs
    /// across the ranks. Oracle: the ranks the module states.
    #[test]
    fn no_job_found_is_a_doubt_and_the_most_telling_of_several_wins() {
        assert_eq!(judged(&[]), Verdict::Doubtful(Doubt::Unknown));
        let unprinted = job(1, State::Aborted, &[], Some(false));
        let doubtful = job(2, State::Aborted, &[], Some(true));
        let unsettled = job(3, State::Processing, &["job-incoming"], Some(true));
        let taken = job(4, State::Completed, &[], Some(true));
        let cancelled = job(5, State::Cancelled, &["job-canceled-at-device"], None);
        let withdrawn = job(6, State::Held, &["job-incoming"], Some(false));
        assert_eq!(
            judged(&[unprinted.clone(), taken.clone(), doubtful.clone()]),
            Verdict::Taken(4)
        );
        assert_eq!(
            judged(&[doubtful.clone(), unsettled, cancelled.clone()]),
            Verdict::Unsettled
        );
        assert_eq!(
            judged(&[doubtful.clone(), cancelled]),
            Verdict::CancelledThere
        );
        assert_eq!(
            judged(&[withdrawn.clone(), doubtful]),
            Verdict::Doubtful(Doubt::Begun)
        );
        assert_eq!(judged(&[unprinted, withdrawn]), Verdict::Withdrawn(6));
        assert_eq!(
            [Doubt::Unknown, Doubt::Begun, Doubt::Unsaid].map(Doubt::said),
            [
                "knows no such job: it may have printed it and forgotten it since",
                "ended it after it began to print it",
                "ended it, and says not whether it began to print it",
            ]
        );
    }
}
