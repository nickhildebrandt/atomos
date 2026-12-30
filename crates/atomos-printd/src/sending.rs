// SPDX-License-Identifier: Apache-2.0

//! A printer's worker: its jobs sent one at a time, in the order they came,
//! each over IPPS by the key confirmed for the printer, then asked after
//! until its printer says it is over.
//!
//! **Sent once.** A job goes by Create-Job and Send-Document where its
//! printer lists both, as every IPP Everywhere printer must (PWG 5100.14
//! section 5.2): a Create-Job whose answer is lost leaves at most a job
//! with no document, which prints nothing, so it is made again; a
//! Send-Document whose answer is lost leaves the printer's number of the
//! job, by which it is asked (Get-Job-Attributes). Where the printer lists
//! Print-Job alone, a job is sent under a name of its own
//! ([`Job::printed_name`]), by which it is looked for among its owner's
//! jobs there, the completed among them (Get-Jobs). Either way a job whose
//! answer was lost is [`State::Doubted`], nothing more goes to its printer
//! until the printer says what it has of it, and it is sent a second time
//! only where its printer says it printed none of it ([`crate::doubt`]);
//! where the printer may have printed it and cannot say, or cannot be asked
//! for as long as the service waits for a printer, it is held for its owner
//! ([`State::Held`]) -- as long as the service waits for a stopped printer,
//! then aborted, never sent again. A request is taken to have reached
//! nothing only where it cannot have ([`client::Error::took_nothing`]).
//!
//! **A printer that cannot take a job now** -- busy, stopped, away -- has
//! the job sent again after a pause, the first [`Patience::first`],
//! doubled each time up to [`Patience::longest`], for as long as its wait
//! allows ([`crate::jobs::Wait::patience`]): an hour for a busy or absent
//! printer, a day for a stopped one, which a person has to start. A job
//! past it is aborted, and its outcome says why. The worker ends once its
//! printer has no job left to send, ask after, follow or hold.
//!
//! **A job its owner cancels** while it is sent or printed is cancelled at
//! its printer where the printer answers, and ends cancelled either way.

use std::collections::BTreeMap;
use std::fs::File;
use std::sync::Arc;
use std::time::Instant;

use atomos_http_agent::Unread;
use atomos_ipp::client::{self, Printer, Which};
use atomos_ipp::job::State as Remote;
use atomos_ipp::operation::Operation;
use atomos_ipp::status::Status;
use atomos_ipp::ticket::Ticket;
use atomos_journal::Priority;
use atomos_journal::message::printd::{
    PRINT_JOB_HELD, PRINT_JOB_SENT_AGAIN, PRINT_JOB_TAKEN, PRINT_JOB_UNANSWERED, PRINT_JOB_WAITING,
};

use crate::doubt::{self, Verdict};
use crate::jobs::{Job, Patience, State, Wait};
use crate::printers::{self, Standing};
use crate::service::{self, Service};

/// The status a printer answers when it takes no job until a person starts
/// it: `server-error-not-accepting-jobs`.
const NOT_ACCEPTING: Status = Status(0x0506);

/// The status a printer answers for a job it does not know:
/// `client-error-not-found`.
const NOT_FOUND: Status = Status(0x0406);

/// What the worker does next.
enum Next {
    /// Sends this job, moved to sending as it was chosen.
    Send(Box<Job>),
    /// Asks its printer after this job, whose answer was lost, by the
    /// printer's number of it where there is one, doubted since the moment
    /// given.
    Ask(Box<Job>, Option<i32>, Option<Instant>),
    /// Follows this job, which its printer took as the number given,
    /// followed since the moment given.
    Follow(Box<Job>, i32, Option<Instant>),
    /// Aborts the job numbered so, held for a doubt as long as its owner
    /// may print it again or drop it.
    Unreleased(i32),
    /// Nothing is due yet: it waits.
    Wait,
    /// Its printer has no job left: it ends.
    End,
}

/// What is due of a job.
#[derive(Clone, Copy)]
enum Due {
    /// It is sent.
    Send,
    /// Its printer is asked after it, its answer lost.
    Ask(Option<i32>),
    /// It is followed, as its printer numbers it.
    Follow(i32),
    /// Held for a doubt, it is aborted.
    Unreleased,
}

/// The worker of the printer `printer` of `service`: until its printer has
/// no job left.
pub fn work(service: &Arc<Service>, printer: &str) {
    loop {
        match next(service, printer) {
            Next::Send(job) => send(service, &job),
            Next::Ask(job, remote, since) => ask(service, &job, remote, since),
            Next::Follow(job, remote, since) => follow(service, &job, remote, since),
            Next::Unreleased(id) => service.unreleased(id),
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
    // Each job its printer took, followed, each whose answer was lost,
    // asked after, and each held for a doubt, ended once its owner left it
    // held too long; and one job sent at a time, in the order they came: the
    // oldest not sent yet, however long it waits -- and none while a job's
    // answer is lost, so that nothing more goes to its printer until it
    // says what it has.
    let watched = mine().filter_map(|job| match job.state {
        State::Printing { remote } => Some((job, Due::Follow(remote))),
        State::Doubted { remote } => Some((job, Due::Ask(remote))),
        State::Held { doubt: Some(_) } => Some((job, Due::Unreleased)),
        _ => None,
    });
    let doubted = mine().any(|job| matches!(job.state, State::Doubted { .. }));
    let sending = mine()
        .find(|job| !doubted && matches!(job.state, State::Queued | State::Waiting(_)))
        .map(|job| (job, Due::Send));
    let mut chosen = None;
    for (job, what) in watched.chain(sending) {
        let (due, since) = held
            .due
            .get(&job.id)
            .map_or((now, None), |(due, since)| (*due, Some(*since)));
        // A job its owner cancelled is due at once, whatever was due of
        // it: to be cancelled at its printer, or here.
        let due = if job.withdrawn { now } else { due };
        if due <= now {
            chosen = Some((job.id, what, since));
            break;
        }
        earliest = Some(earliest.map_or(due, |earliest| earliest.min(due)));
    }
    // Chosen under the lock it was found under: what is chosen is so.
    if let Some((id, what, since)) = chosen
        && let Some(job) = held.jobs.get_mut(&id)
    {
        return match what {
            Due::Follow(remote) => Next::Follow(Box::new(job.clone()), remote, since),
            Due::Ask(remote) => Next::Ask(Box::new(job.clone()), remote, since),
            Due::Unreleased => Next::Unreleased(id),
            Due::Send => {
                let _ = job.moved(State::Sending);
                Next::Send(Box::new(job.clone()))
            }
        };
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
        Ok(Sent::Taken(remote)) => {
            taken(service, id, remote.id, remote.message, remote.impressions);
        }
        Ok(Sent::Unanswered(remote, why)) => unanswered(service, id, remote, &why),
        Err(Failed::Wait(wait, why)) => waited(service, id, wait, &why),
        Err(Failed::Abort(why)) => service.ended(id, State::Aborted(why)),
    }
}

/// The job `id`, taken by its printer as its job `remote`, which says
/// `message` of it and counts `impressions` printed: printing, asked after
/// once a period from now -- at once where its owner cancelled it
/// meanwhile.
fn taken(
    service: &Service,
    id: i32,
    remote: i32,
    message: Option<String>,
    impressions: Option<i32>,
) {
    let mut held = service.held();
    // A job sending or doubted is never forgotten: only a job over is; and
    // only its worker moves it on -- a cancel meanwhile marks it withdrawn.
    held.jobs.entry(id).and_modify(|kept| {
        let _ = kept.moved(State::Printing { remote });
        kept.message = message;
        kept.impressions = impressions.or(kept.impressions);
    });
    let now = Instant::now();
    held.due.insert(id, (now + service.patience.following, now));
    drop(held);
    service.journal(|journal| {
        journal.say(
            Priority::Info,
            &PRINT_JOB_TAKEN,
            format_args!("job {id} is printing: its printer took it as its job {remote}"),
        );
    });
}

/// The job `id`, sent, its printer's answer lost for `why` -- the printer's
/// number of it `remote` where Create-Job gave one: doubted, and its
/// printer asked after it a period on ([`Patience::following`]), once what
/// it was still taking of the broken exchange has settled -- at once where
/// its owner cancels it meanwhile.
fn unanswered(service: &Service, id: i32, remote: Option<i32>, why: &str) {
    let mut held = service.held();
    held.jobs.entry(id).and_modify(|kept| {
        let _ = kept.moved(State::Doubted { remote });
    });
    let now = Instant::now();
    held.due.insert(id, (now + service.patience.following, now));
    drop(held);
    service.journal(|journal| {
        journal.say(
            Priority::Info,
            &PRINT_JOB_UNANSWERED,
            format_args!(
                "job {id}: its printer's answer was lost ({}); the printer is asked what it \
                 has of it before anything more is sent to it",
                crate::outcome::quoted(why)
            ),
        );
    });
}

/// What came of a job sent.
enum Sent {
    /// Its printer took it, as it says.
    Taken(atomos_ipp::job::Job),
    /// Its printer's answer was lost, for the reason said: the printer's
    /// number of it where Create-Job gave one.
    Unanswered(Option<i32>, String),
}

/// Why a job was not taken by its printer.
enum Failed {
    /// It is to be sent again: the printer said why not now.
    Wait(Wait, String),
    /// It is to be aborted, for the reason said.
    Abort(String),
}

/// The job `job` sent to its printer -- by Create-Job and Send-Document
/// where the printer lists both, by Print-Job where not -- under the name
/// of its own: what came of it, or why it was not taken.
fn sent(service: &Service, job: &Job) -> Result<Sent, Failed> {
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
    let ticket = Ticket {
        name: job.printed_name(),
        ..service::ticket(job)
    };
    let in_two_steps = service
        .standing(&entry, &job.account)
        .described()
        .is_some_and(|described| {
            described.description.supports(Operation::CreateJob)
                && described.description.supports(Operation::SendDocument)
        });
    if in_two_steps {
        let created = printer.create(&ticket).map_err(|error| {
            // Lost, its answer leaves a job with no document at most,
            // which prints nothing: cancelled there where the printer
            // lists it, so that it holds up nothing until the printer ends
            // it by its `multiple-operation-time-out`; the job is made
            // again.
            if !error.took_nothing() {
                cancelled_there(&printer, job);
            }
            failed(&error)
        })?;
        return match printer.send_document(created.id, &ticket, &mut document) {
            Ok(remote) => Ok(Sent::Taken(remote)),
            Err(error) if error.took_nothing() || matches!(error, client::Error::Document(_)) => {
                // The job made holds no document, or a part its printer
                // does not print -- the document could not be read here,
                // and is never sent whole: cancelled there, so that it
                // waits for none.
                let _ = printer.cancel(created.id, &job.account);
                Err(failed(&error))
            }
            Err(error) => Ok(Sent::Unanswered(
                Some(created.id),
                atomos_error::said(&error),
            )),
        };
    }
    match printer.print(&ticket, &mut document) {
        Ok(remote) => Ok(Sent::Taken(remote)),
        // A document that could not be read here is never sent whole: the
        // job is aborted, never sent again.
        Err(error) if error.took_nothing() || matches!(error, client::Error::Document(_)) => {
            Err(failed(&error))
        }
        Err(error) => Ok(Sent::Unanswered(None, atomos_error::said(&error))),
    }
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
        client::Error::Unsent(_)
        | client::Error::Unreachable(_)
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

/// The client of the printer of `job`, where it is still the directory's,
/// found, and speaks TLS.
fn reached(service: &Service, job: &Job) -> Option<Printer> {
    let entry = service.entry(&job.printer)?;
    let advertised = service.advertised();
    printers::advertised_as(&entry, &advertised)
        .and_then(|found| printers::client(&entry, found).ok())
}

/// The jobs of `printer` that are `job`'s: the one it numbered `remote`,
/// where it gave a number and still knows it under the name `job` was sent
/// under or none; otherwise those of its owner it lists, the completed
/// among them, under that name.
fn found(
    printer: &Printer,
    job: &Job,
    remote: Option<i32>,
) -> Result<Vec<atomos_ipp::job::Job>, client::Error> {
    let ours = |found: &atomos_ipp::job::Job, unnamed: bool| {
        found
            .name
            .as_deref()
            .map_or(unnamed, |name| job.is_printed_as(name))
    };
    if let Some(number) = remote {
        return match printer.job(number, &job.account) {
            Ok(found) => Ok(Some(found)
                .filter(|found| ours(found, true))
                .into_iter()
                .collect()),
            Err(client::Error::Unusable(atomos_ipp::Unusable::Refused { status }))
                if status == NOT_FOUND =>
            {
                Ok(Vec::new())
            }
            Err(error) => Err(error),
        };
    }
    let mut listed = printer.jobs(&job.account, Which::NotCompleted)?;
    listed.extend(printer.jobs(&job.account, Which::Completed)?);
    listed.retain(|found| ours(found, false));
    Ok(listed)
}

/// The job `job`, doubted since `since` -- its printer's number of it
/// `remote` where there is one -- asked after: followed where its printer
/// has it whole, sent again where its printer printed none of it, held for
/// its owner where it may have, asked again where its printer has not said
/// yet -- cancelled there first where it waits there for its document.
/// A job its owner cancelled is asked after all the same, and ends
/// cancelled at the step that would have sent it again, held it or asked
/// again; one its printer has is cancelled there as it is followed.
fn ask(service: &Arc<Service>, job: &Job, remote: Option<i32>, since: Option<Instant>) {
    let id = job.id;
    let printer = reached(service, job);
    let now = Instant::now();
    let since = since.unwrap_or(now);
    let verdict = match printer.as_ref().map(|printer| found(printer, job, remote)) {
        Some(Ok(found)) => doubt::judged(&found),
        // Not asked: its printer is gone from the directory or the network,
        // or did not answer. Asked again.
        _ => Verdict::Unsettled,
    };
    match verdict {
        Verdict::Taken(number) => taken(service, id, number, None, None),
        Verdict::CancelledThere => {
            service.ended(id, State::Aborted("cancelled at its printer".to_owned()));
        }
        Verdict::Doubtful(doubt) => held(service, job, doubt.said()),
        // Cancelled there, and asked again: it may have begun between the
        // two, which only the printer's word after the cancel says.
        Verdict::Withdrawn(number) => {
            let _ = printer
                .as_ref()
                .map(|printer| printer.cancel(number, &job.account));
            later(service, job, since, now);
        }
        Verdict::Unprinted(number) => again(service, job, number),
        Verdict::Unsettled => later(service, job, since, now),
    }
}

/// The jobs at `printer` of its owner not over under the name `job`'s last
/// sending went under cancelled, as far as the printer answers: the empty
/// job a Create-Job whose answer was lost may have made.
fn cancelled_there(printer: &Printer, job: &Job) {
    let numbers: Vec<i32> = printer
        .jobs(&job.account, Which::NotCompleted)
        .unwrap_or_default()
        .into_iter()
        .filter(|found| {
            found
                .name
                .as_deref()
                .is_some_and(|name| job.is_printed_as(name))
        })
        .map(|found| found.id)
        .collect();
    for number in numbers {
        let _ = printer.cancel(number, &job.account);
    }
}

/// The job `job`, doubted since `since`, asked again a period from `now` --
/// or held, where it was asked after as long as the service waits for a
/// busy or absent printer.
fn later(service: &Service, job: &Job, since: Instant, now: Instant) {
    let patience = service.patience;
    if now.saturating_duration_since(since) >= Wait::Unreachable.patience(&patience) {
        held(
            service,
            job,
            "could not be asked whether it printed it for as long as the service waits for a \
             printer",
        );
        return;
    }
    settled(service, job.id, |due, _| {
        due.insert(job.id, (now + patience.following, since));
    });
}

/// The doubted job `id` settled by `settle`, given the service's due times
/// and the job, under the lock a cancel takes: where its owner cancelled it
/// meanwhile, it ends cancelled in its place -- never sent again, held or
/// asked after once more. Whether it was settled.
fn settled(
    service: &Service,
    id: i32,
    settle: impl FnOnce(&mut BTreeMap<i32, (Instant, Instant)>, &mut Job),
) -> bool {
    let settling = {
        let mut held = service.held();
        let service::Held { jobs, due, .. } = &mut *held;
        match jobs.get_mut(&id) {
            Some(kept) if !kept.withdrawn => {
                settle(due, kept);
                true
            }
            _ => false,
        }
    };
    if settling {
        service.changed.notify_all();
    } else {
        service.ended(id, State::Cancelled);
    }
    settling
}

/// The job `job`, doubted, sent again whole: its printer printed none of
/// its last sending, numbered `first` there -- said.
fn again(service: &Service, job: &Job, first: i32) {
    let id = job.id;
    let queued = settled(service, id, |due, kept| {
        due.remove(&id);
        let _ = kept.moved(State::Queued);
    });
    if !queued {
        return;
    }
    service.journal(|journal| {
        journal.say(
            Priority::Notice,
            &PRINT_JOB_SENT_AGAIN,
            format_args!(
                "job {id} is sent again, whole: its printer printed none of the first \
                 sending (its job {first})"
            ),
        );
    });
}

/// The job `job`, doubted, held for its owner: its printer, as `why` says
/// after its name, may have printed it, and can say no more -- the owner
/// told in one sentence, which names both of what they may do.
fn held(service: &Service, job: &Job, why: &str) {
    let id = job.id;
    let printer = &job.printer;
    // Held until its owner acts, or as long as the service waits for a
    // stopped printer: then aborted, never sent again (Service::unreleased).
    let now = Instant::now();
    let until = now + service.patience.stopped;
    let holding = settled(service, id, |due, kept| {
        due.insert(id, (until, now));
        let _ = kept.moved(State::Held {
            doubt: Some(why.to_owned()),
        });
        kept.message = Some(format!(
            "The printer {printer} may have printed this already, and cannot say: print it \
             again, or drop it."
        ));
    });
    if !holding {
        return;
    }
    service.journal(|journal| {
        journal.say(
            Priority::Warning,
            &PRINT_JOB_HELD,
            format_args!(
                "job {id} is held: its printer {printer} {why}; it is not sent again until \
                 its owner prints it again or drops it, and is aborted where they do neither \
                 within {} s",
                service.patience.stopped.as_secs()
            ),
        );
    });
}

/// The job `job` its printer took as `remote`, followed `since`, asked after: over
/// where its printer says so, cancelled there where its owner cancelled
/// it, left to its printer where it was followed as long as the service
/// follows a job.
fn follow(service: &Arc<Service>, job: &Job, remote: i32, since: Option<Instant>) {
    let id = job.id;
    let printer = reached(service, job);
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
