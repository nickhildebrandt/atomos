// SPDX-License-Identifier: Apache-2.0

//! A printer's worker: its jobs sent one at a time, in the order they came,
//! each over IPPS by the key confirmed for the printer, then asked after
//! until its printer says it is over.
//!
//! **A printer that cannot take a job now** -- busy, stopped, away -- has
//! the job sent again after a pause, the first [`Patience::first`],
//! doubled each time up to [`Patience::longest`], for as long as its wait
//! allows ([`crate::jobs::Wait::patience`]): an hour for a busy or absent
//! printer, a day for a stopped one, which a person has to start. A job
//! past it is aborted, and its outcome says why. The worker ends once its
//! printer has no job left to send or follow.
//!
//! **A job its owner cancels** while it is sent or printed is cancelled at
//! its printer where the printer answers, and ends cancelled either way.

use std::fs::File;
use std::sync::Arc;
use std::time::Instant;

use atomos_http_agent::Unread;
use atomos_ipp::client;
use atomos_ipp::job::State as Remote;
use atomos_ipp::status::Status;
use atomos_journal::Priority;
use atomos_journal::message::printd::{PRINT_JOB_TAKEN, PRINT_JOB_WAITING};

use crate::jobs::{Job, Patience, State, Wait};
use crate::printers::{self, Standing};
use crate::service::{self, Service};

/// The status a printer answers when it takes no job until a person starts
/// it: `server-error-not-accepting-jobs`.
const NOT_ACCEPTING: Status = Status(0x0506);

/// What the worker does next.
enum Next {
    /// Sends this job, moved to sending as it was chosen.
    Send(Box<Job>),
    /// Follows this job, which its printer took as the number given,
    /// followed since the moment given.
    Follow(Box<Job>, i32, Option<Instant>),
    /// Nothing is due yet: it waits.
    Wait,
    /// Its printer has no job left: it ends.
    End,
}

/// The worker of the printer `printer` of `service`: until its printer has
/// no job left.
pub fn work(service: &Arc<Service>, printer: &str) {
    loop {
        match next(service, printer) {
            Next::Send(job) => send(service, &job),
            Next::Follow(job, remote, since) => follow(service, &job, remote, since),
            Next::Wait => {}
            Next::End => return,
        }
    }
}

/// What the worker of `printer` does next, waiting where nothing is due.
fn next(service: &Service, printer: &str) -> Next {
    let mut held = service.held();
    let mut earliest: Option<Instant> = None;
    let now = Instant::now();
    let mine = || held.jobs.values().filter(|job| job.printer == printer);
    // Each job its printer took, followed; and one job sent at a time, in
    // the order they came: the oldest not sent yet, however long it waits.
    let following = mine().filter_map(|job| match job.state {
        State::Printing { remote } => Some((job, Some(remote))),
        _ => None,
    });
    let sending = mine()
        .find(|job| matches!(job.state, State::Queued | State::Waiting(_)))
        .map(|job| (job, None));
    let mut chosen = None;
    for (job, remote) in following.chain(sending) {
        let (due, since) = held
            .due
            .get(&job.id)
            .map_or((now, None), |(due, since)| (*due, Some(*since)));
        // A job its owner cancelled is due at once, whatever was due of
        // it: to be cancelled at its printer, or here.
        let due = if job.withdrawn { now } else { due };
        if due <= now {
            chosen = Some((job.id, remote, since));
            break;
        }
        earliest = Some(earliest.map_or(due, |earliest| earliest.min(due)));
    }
    // Chosen under the lock it was found under: what is chosen is so.
    if let Some((id, remote, since)) = chosen
        && let Some(job) = held.jobs.get_mut(&id)
    {
        if let Some(remote) = remote {
            return Next::Follow(Box::new(job.clone()), remote, since);
        }
        let _ = job.moved(State::Sending);
        return Next::Send(Box::new(job.clone()));
    }
    let Some(earliest) = earliest else {
        held.workers.remove(printer);
        return Next::End;
    };
    let wait = earliest.saturating_duration_since(now);
    drop(
        service
            .changed
            .wait_timeout(held, wait)
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    Next::Wait
}

/// The job `job`, sending, sent to its printer.
fn send(service: &Arc<Service>, job: &Job) {
    let id = job.id;
    match sent(service, job) {
        Ok(remote) => {
            let mut held = service.held();
            // A job sending is never forgotten: only a job over is; and only
            // its worker moves it on -- a cancel meanwhile marks it withdrawn.
            held.jobs.entry(id).and_modify(|kept| {
                let _ = kept.moved(State::Printing { remote: remote.id });
                kept.message = remote.message;
                kept.impressions = remote.impressions;
            });
            // Asked after once a period, from the moment its printer took
            // it -- at once where its owner cancelled it meanwhile.
            let now = Instant::now();
            held.due.insert(id, (now + service.patience.following, now));
            drop(held);
            service.journal(|journal| {
                journal.say(
                    Priority::Info,
                    &PRINT_JOB_TAKEN,
                    format_args!(
                        "job {id} is printing: its printer took it as its job {}",
                        remote.id
                    ),
                );
            });
        }
        Err(Failed::Wait(wait, why)) => waited(service, id, wait, &why),
        Err(Failed::Abort(why)) => service.ended(id, State::Aborted(why)),
    }
}

/// Why a job was not taken by its printer.
enum Failed {
    /// It is to be sent again: the printer said why not now.
    Wait(Wait, String),
    /// It is to be aborted, for the reason said.
    Abort(String),
}

/// The job `job` sent to its printer: the printer's word of it, or why it
/// was not taken.
fn sent(service: &Service, job: &Job) -> Result<atomos_ipp::job::Job, Failed> {
    let entry = service.entry(&job.printer).ok_or_else(|| {
        Failed::Abort(format!(
            "the printer {} is no longer the directory's",
            job.printer
        ))
    })?;
    let advertised = service.advertised();
    let Some(found) = printers::advertised_as(&entry, &advertised) else {
        return Err(Failed::Wait(
            Wait::Unreachable,
            Standing::Absent.hindrance().unwrap_or_default(),
        ));
    };
    let printer = printers::client(&entry, found)
        .map_err(|_| Failed::Abort(Standing::Unencrypted.hindrance().unwrap_or_default()))?;
    let mut document = File::open(service.spooled(job.id)).map_err(|error| {
        Failed::Abort(format!(
            "its document could not be read: {}",
            atomos_error::said(&error)
        ))
    })?;
    printer
        .print(&service::ticket(job), &mut document)
        .map_err(|error| failed(&error))
}

/// What `error` of a printer asked to print says for its job.
fn failed(error: &client::Error) -> Failed {
    let why = atomos_error::said(error);
    match error {
        client::Error::Unusable(atomos_ipp::Unusable::Refused { status })
            if *status == NOT_ACCEPTING =>
        {
            Failed::Wait(Wait::Stopped, why)
        }
        client::Error::Unusable(atomos_ipp::Unusable::Refused { status })
            if status.is_temporary() =>
        {
            Failed::Wait(Wait::Busy, why)
        }
        client::Error::Unreachable(_)
        | client::Error::Unread(
            Unread::Late(_)
            | Unread::CutShort { .. }
            | Unread::Stalled { .. }
            | Unread::Broken(_)
            | Unread::Untaken(_),
        ) => match printers::refused(error) {
            Standing::KeyChanged { .. } => {
                Failed::Abort(printers::refused(error).hindrance().unwrap_or(why))
            }
            _ => Failed::Wait(Wait::Unreachable, why),
        },
        _ => Failed::Abort(why),
    }
}

/// The job `id` set to wait for `wait`, said by `why` -- or aborted where
/// it waited as long as its wait allows.
fn waited(service: &Service, id: i32, wait: Wait, why: &str) {
    let patience: Patience = service.patience;
    let now = Instant::now();
    let next = {
        let mut held = service.held();
        let since = held.due.get(&id).map_or(now, |(_, since)| *since);
        let waits = now.saturating_duration_since(since) < wait.patience(&patience);
        // Judged under the lock a cancel takes: a job its owner cancelled
        // while it was sent is cancelled, never sent again. A job sending
        // is never forgotten: only a job over is.
        match held.jobs.get_mut(&id) {
            Some(job) if job.withdrawn => State::Cancelled,
            Some(job) if waits => {
                let _ = job.moved(State::Waiting(wait));
                job.message = Some(why.to_owned());
                let pause = patience.pause(job.attempts);
                held.due.insert(id, (now + pause, since));
                State::Waiting(wait)
            }
            _ => State::Aborted(format!(
                "its printer could not take it for as long as the service waits: {why}"
            )),
        }
    };
    if next == State::Waiting(wait) {
        service.journal(|journal| {
            journal.say(
                Priority::Info,
                &PRINT_JOB_WAITING,
                // Quoted: the printer's words forge no line of the service's.
                format_args!(
                    "job {id} waits for its printer: {}",
                    crate::outcome::quoted(why)
                ),
            );
        });
    } else {
        service.ended(id, next);
    }
}

/// The job `job` its printer took as `remote`, followed `since`, asked after: over
/// where its printer says so, cancelled there where its owner cancelled
/// it, left to its printer where it was followed as long as the service
/// follows a job.
fn follow(service: &Arc<Service>, job: &Job, remote: i32, since: Option<Instant>) {
    let id = job.id;
    let entry = service.entry(&job.printer);
    let advertised = service.advertised();
    let printer = entry.as_ref().and_then(|entry| {
        printers::advertised_as(entry, &advertised)
            .and_then(|found| printers::client(entry, found).ok())
    });
    if job.withdrawn {
        if let Some(printer) = &printer {
            let _ = printer.cancel(remote, &job.account);
        }
        service.ended(id, State::Cancelled);
        return;
    }
    let now = Instant::now();
    let asked = printer.map(|printer| printer.job(remote, &job.account));
    match asked {
        Some(Ok(state)) if state.state.is_over() => {
            service.held().jobs.entry(id).and_modify(|kept| {
                kept.impressions = state.impressions.or(kept.impressions);
                kept.message.clone_from(&state.message);
            });
            let ended = match state.state {
                Remote::Completed => State::Completed,
                Remote::Cancelled => State::Aborted("cancelled at its printer".to_owned()),
                _ => State::Aborted(state.message.clone().unwrap_or_else(|| {
                    format!("its printer aborted it: {}", state.reasons.join(", "))
                })),
            };
            service.ended(id, ended);
        }
        _ if since.is_some_and(|since| {
            now.saturating_duration_since(since) >= service.patience.followed
        }) =>
        {
            service.ended(id, State::Unfollowed);
        }
        asked => {
            let mut held = service.held();
            for state in asked.into_iter().flatten() {
                held.jobs.entry(id).and_modify(|kept| {
                    kept.impressions = state.impressions.or(kept.impressions);
                    kept.message = state.message;
                });
            }
            let since = since.unwrap_or(now);
            held.due
                .insert(id, (now + service.patience.following, since));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_http_agent::{Came, Failure, Given, Late, Step, Unread};
    use atomos_ipp::client::Error;

    use super::{Failed, failed};
    use crate::jobs::Wait;
    use crate::printers::{self, Standing};

    /// Verifies: REQ-PRINT-54. Technique: partition. Oracle:
    /// specification, the wait for a printer that answered nothing
    /// (`Wait::Unreachable`).
    ///
    /// A printer's answer to a job sent that did not come whole -- late,
    /// or its connection dropped: cut short where the printer reset it, as
    /// every end of IPPS's TLS without its closure is, and the connection's
    /// failure where the kernel's probes found the network gone
    /// (`ETIMEDOUT`) -- is no word of the printer's on the job: the job
    /// waits for its printer, said in the client's words, and the printer
    /// stands out of reach. The other class of a body not read, one longer
    /// than the client takes, is the printer's word, and aborts the job.
    /// What waits is sent again once the printer answers, as printd does
    /// today: a printer that took the job before its answer was lost
    /// prints it twice. Block 02-printonce turns that -- it asks the
    /// printer before a second sending, else holds the job and tells the
    /// person -- and this test with it.
    #[test]
    fn a_job_whose_answer_came_late_or_whose_connection_dropped_waits_for_its_printer() {
        // ETIMEDOUT, as the kernel ends a connection its probes found dead.
        let gone = std::io::Error::from_raw_os_error(110);
        for unread in [
            Unread::Late(Late {
                at: "printer:631".to_owned(),
                step: Step::Body,
                given: Given::Step(Duration::ZERO),
                came: Some(Came { bytes: 0, of: None }),
            }),
            Unread::CutShort {
                at: "printer:631".to_owned(),
                came: Came {
                    bytes: 0,
                    of: Some(1),
                },
            },
            Unread::Broken(Failure::Connection {
                at: "printer:631".to_owned(),
                cause: gone,
            }),
        ] {
            let error = Error::Unread(unread);
            let said = atomos_error::said(&error);
            assert!(
                matches!(failed(&error), Failed::Wait(Wait::Unreachable, why) if why == said),
                "{said}"
            );
            assert_eq!(printers::refused(&error), Standing::Unreachable(said));
        }
        let longer = Error::Unread(Unread::Oversized {
            at: "printer:631".to_owned(),
            most: 1,
        });
        let said = atomos_error::said(&longer);
        assert!(
            matches!(failed(&longer), Failed::Abort(why) if why == said),
            "{said}"
        );
    }
}
