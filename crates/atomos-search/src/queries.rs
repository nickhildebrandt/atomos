// SPDX-License-Identifier: Apache-2.0

//! The queries the shell asks, answered on a thread of their own -- so
//! that the bus is read while one is searched -- and given up once they
//! are stale (roadmap M22.48: generations and cancellation of a stale
//! query).
//!
//! **Generations.** Each sender's queries are numbered as they come
//! ([`Generations`]): a query is stale once a later one of the same
//! sender came, since the shell shows the answer to the last thing typed
//! alone and drops the others as they come (decision 0262, point 6). A
//! stale query waiting is answered at once with no results, never
//! searched; one being searched is given up within a few hundred
//! microseconds ([`crate::names::ASKED_EVERY`]) and answered so. A sender
//! is the bus's unique name of a connection, which the bus never gives
//! twice, so a later connection of the shell starts its own count.
//!
//! **Bounded.** At most [`SENDERS`] senders are counted at once: one past
//! it forgets the senders with no query in flight, and where every one
//! has one, the oldest count -- whose queries then are no longer given up
//! early, only answered.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, PoisonError, RwLock};

use atomos_dbus::message::Message;
use atomos_dbus::specified::INVALID_ARGS;
use atomos_search_interface::Unmade;
use atomos_search_interface::find::{self, Find, Found};
use atomos_search_interface::provider as interface;

use crate::index::Index;
use crate::names::Kind;
use crate::provider;

/// The most senders whose queries are counted at once: the shell is one,
/// a test or a second shell another.
pub const SENDERS: usize = 64;

/// A query's place among its sender's.
#[derive(Debug, Clone)]
pub struct Ticket {
    generation: u64,
    current: Arc<AtomicU64>,
}

impl Ticket {
    /// A ticket that is never stale: of a call that is no query.
    #[must_use]
    pub fn lasting() -> Self {
        Self {
            generation: 0,
            current: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Whether a later query of the same sender came.
    #[must_use]
    pub fn is_stale(&self) -> bool {
        // Ordering: Acquire -- pairs with the increment in `Generations::ticket`; the count
        // publishes no data -- a query that sees a later generation only gives up, and the
        // job itself came through the jobs' channel, which orders it.
        // Relaxed would do, and stays unwritten while no loom model of this crate proves it.
        self.current.load(Ordering::Acquire) != self.generation
    }
}

/// Each sender's latest query.
#[derive(Debug, Default)]
pub struct Generations {
    senders: BTreeMap<String, Arc<AtomicU64>>,
}

impl Generations {
    /// The ticket of a new query of `sender`, which makes every earlier
    /// one of it stale.
    pub fn ticket(&mut self, sender: &str) -> Ticket {
        if !self.senders.contains_key(sender) && self.senders.len() >= SENDERS {
            self.forget();
        }
        let current = Arc::clone(self.senders.entry(sender.to_owned()).or_default());
        // Ordering: AcqRel -- the release pairs with the load in `Ticket::is_stale`, and the
        // read-modify-write alone gives each query its own generation; the count publishes no
        // data, and only `Generations`, through `&mut self`, writes it.
        // Relaxed would do, and stays unwritten while no loom model of this crate proves it.
        let generation = current.fetch_add(1, Ordering::AcqRel) + 1;
        Ticket {
            generation,
            current,
        }
    }

    /// How many senders are counted.
    #[must_use]
    pub fn counted(&self) -> usize {
        self.senders.len()
    }

    /// The senders with no query in flight forgotten -- and where each has
    /// one, all of them: their queries are answered still, only no longer
    /// given up early.
    fn forget(&mut self) {
        self.senders
            .retain(|_, current| Arc::strong_count(current) > 1);
        if self.senders.len() >= SENDERS {
            self.senders.clear();
        }
    }
}

/// What a call asks of the index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    /// The results of the terms.
    Results(Vec<String>),
    /// What the shell shows of each result.
    Metas(Vec<String>),
    /// The names beneath a folder, as Files' search asks for them.
    Find(Find),
}

/// A call to answer from the index.
#[derive(Debug)]
pub struct Job {
    /// The call, which the answer goes to.
    pub call: Message,
    /// What it asks.
    pub asked: Asked,
    /// Its place among its sender's queries.
    pub ticket: Ticket,
}

/// The answer to `job` from `index` of the home at `home`: the results,
/// none where the query was stale or went stale while it was searched;
/// the descriptions of the results the index holds, each with its kind --
/// a file's where the index no longer holds it; the names beneath a
/// folder -- none found where the question went stale -- or the refusal of
/// a folder spelt otherwise than an identifier.
///
/// # Errors
///
/// [`Unmade`] where the call is none an answer can be made to.
pub fn answered(index: &RwLock<Index>, home: &Path, job: &Job) -> Result<Message, Unmade> {
    match &job.asked {
        Asked::Results(terms) => {
            if job.ticket.is_stale() {
                return interface::results(&job.call, Vec::new());
            }
            let ticket = &job.ticket;
            let index = index.read().unwrap_or_else(PoisonError::into_inner);
            // None where the ticket went stale, and none where the home is
            // no absolute path, whose files no URI names: the service's home
            // is the person's, an absolute path by the account database.
            let identifiers =
                provider::result_set_until(&index, home, terms, &|| ticket.is_stale())
                    .and_then(Result::ok)
                    .unwrap_or_default();
            drop(index);
            interface::results(&job.call, identifiers)
        }
        Asked::Metas(identifiers) => {
            let index = index.read().unwrap_or_else(PoisonError::into_inner);
            let names = index.names();
            let described = provider::metas(home, identifiers)
                .into_iter()
                .map(|meta| {
                    let kind = provider::read(home, &meta.id)
                        .ok()
                        .and_then(|path| names.at_path(&path))
                        .and_then(|node| names.kind(node))
                        .unwrap_or(Kind::File);
                    (meta, provider::icon(kind))
                })
                .collect();
            drop(index);
            interface::metas(&job.call, described)
        }
        Asked::Find(asked) => {
            let given_up = Found::Held {
                found: Vec::new(),
                complete: false,
                closed: Vec::new(),
            };
            if job.ticket.is_stale() {
                return find::answer(&job.call, &given_up);
            }
            let ticket = &job.ticket;
            let index = index.read().unwrap_or_else(PoisonError::into_inner);
            let found = provider::found_until(&index, home, asked, &|| ticket.is_stale());
            drop(index);
            match found {
                Ok(found) => find::answer(&job.call, &found.unwrap_or(given_up)),
                // The folder asked is not said back: Files says the
                // refusal to the journal, where a person's folder is no
                // text (decision 0122).
                Err(malformed) => Ok(Message::error(
                    &job.call,
                    INVALID_ARGS,
                    &atomos_error::said(&malformed),
                )?),
            }
        }
    }
}

/// Answers every job `jobs` brings from `index` of the home at `home`,
/// each answer handed to `answers` and `wake` written, until `jobs` ends:
/// no job can come any more.
/// The jobs that wait are taken together, so that a stale one among them
/// is answered without a search.
pub fn serve(
    jobs: &Receiver<Job>,
    answers: &Sender<Result<Message, Unmade>>,
    wake: &impl Fn(),
    index: &RwLock<Index>,
    home: &Path,
) {
    while let Ok(first) = jobs.recv() {
        let mut waiting = vec![first];
        waiting.extend(jobs.try_iter());
        for job in &waiting {
            // The answers' receiver outlives the searcher: the jobs' end
            // is what ends it.
            drop(answers.send(answered(index, home, job)));
            wake();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::RwLock;

    use atomos_dbus::message::Message;
    use atomos_search_interface::find::{self, Find, Found};

    use super::{Asked, Generations, Job, SENDERS, Ticket, answered};
    use crate::home::Home;
    use crate::index::Index;
    use crate::names::Names;

    /// A call as the bus hands one over: with a serial and a sender.
    fn call(member: &str) -> Message {
        let call = Message::method_call("/de/ts13/atomos/Search", member)
            .and_then(|call| call.with_sender(":1.7"))
            .expect("a call");
        let bytes = call.encode(std::num::NonZeroU32::MIN).expect("encoded");
        Message::read(&bytes).expect("read")
    }

    /// The texts of an answer's `as`.
    fn texts(answer: &Message) -> Vec<String> {
        answer.body().expect("a body")[0]
            .array()
            .expect("an array")
            .items()
            .iter()
            .filter_map(|item| item.string().map(str::to_owned))
            .collect()
    }

    /// Requirement: a stale query is answered with no results and never
    /// searched; the current one is searched (roadmap M22.48:
    /// cancellation of a stale query). Technique: state transition of one
    /// sender's two queries over the same index. Oracle: the index holds a
    /// match, so the stale answer's emptiness is the giving up, and the
    /// current answer names the match.
    #[test]
    fn a_stale_query_is_answered_without_a_search_and_the_current_one_is_searched() {
        let home = tempfile::tempdir().expect("a home");
        std::fs::write(home.path().join("report.odt"), b"").expect("written");
        let opened =
            std::os::fd::OwnedFd::from(std::fs::File::open(home.path()).expect("the home"));
        let mut index = Index::new(Home::new(opened), Names::new(), 1);
        index.rescan();
        let index = RwLock::new(index);
        let mut generations = Generations::default();
        let stale = generations.ticket(":1.7");
        let current = generations.ticket(":1.7");
        let job = |ticket| Job {
            call: call("GetInitialResultSet"),
            asked: Asked::Results(vec!["report".to_owned()]),
            ticket,
        };
        let given_up = answered(&index, home.path(), &job(stale)).expect("answered");
        assert_eq!(texts(&given_up), [] as [String; 0]);
        let searched = answered(&index, home.path(), &job(current)).expect("answered");
        assert_eq!(
            texts(&searched),
            [format!("file://{}/report.odt", home.path().display())]
        );
    }

    /// Verifies: R4.6. Technique: state-transition. Oracle: specification.
    ///
    /// Files' question gone stale is answered with nothing found and cut short,
    /// never searched; the current one is searched (roadmap M22.54; decision
    /// 0262, point 6). Inputs: state transition of one sender's two questions
    /// over the same index. Judged by: the index holds a match, so the stale
    /// answer's emptiness is the giving up, and the current answer names the
    /// match, whole.
    #[test]
    fn a_stale_find_is_answered_cut_short_and_the_current_one_is_searched() {
        let home = tempfile::tempdir().expect("a home");
        std::fs::write(home.path().join("report.odt"), b"").expect("written");
        let opened =
            std::os::fd::OwnedFd::from(std::fs::File::open(home.path()).expect("the home"));
        let mut index = Index::new(Home::new(opened), Names::new(), 1);
        index.rescan();
        let index = RwLock::new(index);
        let mut generations = Generations::default();
        let stale = generations.ticket(":1.7");
        let current = generations.ticket(":1.7");
        let folder = format!("file://{}", home.path().display());
        let job = |ticket| Job {
            call: call("Find"),
            asked: Asked::Find(Find {
                folder: folder.clone(),
                text: "report".to_owned(),
                hidden: false,
            }),
            ticket,
        };
        let given_up = answered(&index, home.path(), &job(stale)).expect("answered");
        assert_eq!(
            find::found(&given_up),
            Ok(Found::Held {
                found: Vec::new(),
                complete: false,
                closed: Vec::new(),
            })
        );
        let searched = answered(&index, home.path(), &job(current)).expect("answered");
        assert_eq!(
            find::found(&searched),
            Ok(Found::Held {
                found: vec![format!("{folder}/report.odt")],
                complete: true,
                closed: Vec::new(),
            })
        );
    }

    /// Requirement: a query is stale once a later one of its sender came,
    /// and only then (roadmap M22.48: generations). Technique: state
    /// transition over two senders. Oracle: decision 0262, point 6 -- the
    /// answers to a query typed over are dropped; another sender's query
    /// makes none stale.
    #[test]
    fn a_query_is_stale_once_a_later_one_of_its_sender_came() {
        let mut generations = Generations::default();
        let first = generations.ticket(":1.1");
        assert!(!first.is_stale());
        let other = generations.ticket(":1.2");
        assert!(!first.is_stale(), "another sender's query");
        let second = generations.ticket(":1.1");
        assert!(first.is_stale());
        assert!(!second.is_stale());
        assert!(!other.is_stale());
        assert!(!Ticket::lasting().is_stale());
    }

    /// Requirement: the senders counted are bounded (rulebook R18.2: what
    /// another process sends bounds what is kept). Technique: boundary
    /// values at the bound and one past it, with and without a query in
    /// flight. Oracle: at most `SENDERS` are counted; a sender with a
    /// query in flight keeps its count while another can be forgotten.
    #[test]
    fn the_senders_counted_are_bounded() {
        let mut generations = Generations::default();
        let held = generations.ticket(":1.0");
        for sender in 1..SENDERS {
            let _ = generations.ticket(&format!(":1.{sender}"));
        }
        assert_eq!(generations.counted(), SENDERS);
        let _ = generations.ticket(":2.0");
        assert_eq!(
            generations.counted(),
            2,
            "the one in flight and the new one"
        );
        let later = generations.ticket(":1.0");
        assert!(held.is_stale() && !later.is_stale(), "its count kept");
        // Every one in flight: all forgotten, the new one counted.
        let in_flight: Vec<_> = (0..SENDERS)
            .map(|sender| generations.ticket(&format!(":3.{sender}")))
            .collect();
        assert!(generations.counted() <= SENDERS);
        let _ = generations.ticket(":4.0");
        assert!(generations.counted() <= SENDERS);
        drop(in_flight);
    }
}
