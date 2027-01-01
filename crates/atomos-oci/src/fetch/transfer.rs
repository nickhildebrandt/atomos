// SPDX-License-Identifier: Apache-2.0

//! One request of the scheduler's: a range of a file streamed into its
//! partial file, or a small file read whole -- its answer judged as
//! [`super::range::judged`] says, its redirects held to the scheme rule,
//! and a host's `Retry-After` read where it asks for a pause.

use std::fs::File;
use std::io::{self, Read, Seek as _, Write as _};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use atomos_cryptography::tls::revocation::Checked;
use atomos_http_agent::Failure;
use atomos_http_agent::policy::{ARCHIVE, PLAIN_MIRROR};
use atomos_uri::Reference;

use super::controller::Ending;
use super::files::{self, Lock};
use super::range::{self, Answer, Asked};
use super::{
    BYTES, CHUNK, Error, Exchange, Inner, Outcome, RANGE, RETRY_AFTER_MOST, TOOK, Task, URL,
    Wanted, attempt,
};
use crate::client::body_budget_at;

/// Why a small file's transfer ended.
pub(super) enum Again {
    /// Ask again, not before the pause the host named where it named one;
    /// with what the transfer says of its host's number of connections.
    Again {
        why: String,
        after: Option<Duration>,
        ending: Ending,
    },
    /// Do not.
    Final(Error),
}

impl Again {
    /// What the transfer says of its host's number of connections: an
    /// answer refused is an answer; a redirect refused, or a body too long,
    /// says nothing of it.
    pub(super) fn ending(&self) -> Option<Ending> {
        match self {
            Self::Again { ending, .. } => Some(*ending),
            Self::Final(Error::Refused { .. }) => Some(Ending::Answered),
            Self::Final(_) => None,
        }
    }
}

impl Inner {
    /// One range of one file, from where its partial file ends to its end:
    /// the file's lock taken first where its transfers hold none yet, and
    /// handed back with what became of the range.
    pub(super) fn transfer(
        self: &Arc<Self>,
        client: &atomos_https::Client,
        host: &str,
        task: &Task,
    ) -> (Outcome, Option<Arc<Lock>>) {
        let wanted = &task.wanted;
        let lock = match &task.lock {
            Some(lock) => Arc::clone(lock),
            None => match files::locked(wanted) {
                Ok(Some(lock)) => Arc::new(lock),
                // Held, the file in its place: kept by its holder, which
                // lets go once its last transfer ends.
                Ok(None) if files::present(wanted) => return (Outcome::Present, None),
                Ok(None) => return (Outcome::Busy(files::progress(wanted)), None),
                Err(error) => return (Outcome::Refused(error), None),
            },
        };
        // Taken now: whoever held it before -- another build, this one's
        // earlier transfer -- may have kept the file.
        if task.lock.is_none() && files::present(wanted) {
            return (Outcome::Present, Some(lock));
        }
        (self.ranged(client, host, (task, &lock)), Some(lock))
    }

    /// [`Inner::transfer`], the lock held.
    fn ranged(
        self: &Arc<Self>,
        client: &atomos_https::Client,
        host: &str,
        (task, lock): (&Task, &Arc<Lock>),
    ) -> Outcome {
        let wanted = &task.wanted;
        // Ordering: Relaxed -- a stop flag that is only polled; on seeing it the transfer
        // returns and reads nothing the setter wrote before the state mutex is taken.
        if task.superseded.load(Ordering::Relaxed) {
            return Outcome::Stopped;
        }
        let path = task.path.clone();
        let (mut file, had) = match self.resumable(&path, task, lock) {
            Ok(resumable) => resumable,
            Err(outcome) => return outcome,
        };
        // A host that gives no ranges one can rely on is asked for the
        // whole file, from its first byte, whatever a partial file holds.
        let from = if task.ranges {
            task.span.start + had
        } else {
            task.span.start
        };
        let ranged = task.ranges && (task.ranged || from > 0);
        let started = Instant::now();
        let response = match self.asked_from(client, task, (from, ranged)) {
            Ok(response) => response,
            Err(outcome) => return outcome,
        };
        if let Err(error) = redirected(&response.redirects(), true) {
            return Outcome::Refused(error);
        }
        let status = response.status();
        let asked = Asked {
            span: task.span,
            from,
            size: wanted.size,
            ranged,
        };
        let content_range = response.header("content-range").map(str::to_owned);
        let whole = match range::judged(status, content_range.as_deref(), &asked) {
            Answer::Range => false,
            Answer::Whole => true,
            Answer::Unranged => return Outcome::Unranged,
            Answer::Missing => return Outcome::Missing(status),
            Answer::Again => {
                if status == 416 {
                    let _ = file.set_len(0);
                }
                let after = paused_for(&response);
                return match status {
                    429 | 503 => Outcome::Throttled { status, after },
                    416 => Outcome::Again {
                        why: "answered 416: its partial file is not the file's".to_owned(),
                        after,
                    },
                    _ => Outcome::Again {
                        why: format!("answered {status}"),
                        after,
                    },
                };
            }
            Answer::Refused => {
                return Outcome::Refused(Error::Refused {
                    url: task.url.clone(),
                    status,
                });
            }
        };
        if !whole && task.span.start == 0 && task.ranged {
            self.ranges_given(host, (&wanted.sha256, task.cut), lock);
        }
        let have = if whole { 0 } else { from - task.span.start };
        let paced = Paced {
            asked: started,
            shared: task.shared,
            // Its range answered, or the whole of a file of one range from
            // its first byte, from a host that gives ranges: a part answered
            // whole begins anew.
            kept: task.ranges && (!whole || (from == task.span.start && !task.ranged)),
        };
        let streamed = self.streamed(
            host,
            task,
            (&mut file, &path),
            response,
            (whole, have, paced),
        );
        let arrived = match streamed {
            Ok(arrived) => arrived,
            Err(outcome) => return outcome,
        };
        let range = (ranged && !whole).then(|| format!("{from}-{}", task.span.end - 1));
        done(&task.url, arrived, started.elapsed(), range.as_deref());
        // A range of several is held to the file's hash once they are
        // joined; a file of one range, or one answered whole, now.
        if task.ranged && !whole {
            return Outcome::Done;
        }
        if whole && task.ranged {
            files::discard_others(wanted, task.span.start);
        }
        verdict((&mut file, &path), wanted, lock, ranged && whole)
    }

    /// The answer to `task`'s request from its byte `from` -- a range where
    /// it is `ranged` -- or what a request that brought none comes to. Its
    /// body is bounded once, by the client, at its share of the slowest line
    /// as it is asked ([`super::Settings::shared`]): no timeout of the
    /// scheduler's own beside it.
    fn asked_from(
        &self,
        client: &atomos_https::Client,
        task: &Task,
        (from, ranged): (u64, bool),
    ) -> Result<atomos_http_agent::Answer, Outcome> {
        let budget = body_budget_at(
            task.span.end - from,
            self.settings.shared(task.shared),
            self.settings.body_at_least,
        );
        let mut request = client.get(&task.url).within(attempt(budget));
        if ranged {
            request = request.header(
                "Range",
                &format!("bytes={from}-{}", task.span.end.saturating_sub(1)),
            );
        }
        // The whole file, where the host gives it in place of a range: no
        // body is longer ([`Inner::streamed`] lowers the bound to what the
        // answer's head says is to come).
        let bound = atomos_http_agent::Bound::new(task.wanted.size, budget);
        request
            .call(bound)
            .map_err(|error| failure(&task.url, &error))
    }

    /// The partial file of `task`'s range and how much of it is there: or
    /// what became of the range without a request -- it was whole already,
    /// and kept where it held. One that holds more than its range -- of an
    /// earlier cut of the file -- is begun again. Whatever it holds is an
    /// earlier transfer's, so the file is marked as resumed: one that then
    /// comes out wrong is fetched once more from its first byte, whatever
    /// its host gives.
    fn resumable(&self, path: &Path, task: &Task, lock: &Lock) -> Result<(File, u64), Outcome> {
        let wanted = &task.wanted;
        let mut file = files::created(path, false).map_err(Outcome::Refused)?;
        let mut had = file.metadata().map_or(0, |metadata| metadata.len());
        if had > task.span.len() {
            // Opened anew, cut to nothing.
            file = files::created(path, true).map_err(Outcome::Refused)?;
            had = 0;
        }
        if had > 0 {
            self.mark_resumed(&wanted.sha256);
        }
        if had < task.span.len() {
            return Ok((file, had));
        }
        if task.ranged {
            return Err(Outcome::Done);
        }
        // Whole already, from a transfer that ended before it was kept:
        // held to its hash, and kept.
        Err(verdict((&mut file, path), wanted, lock, false))
    }

    /// The body of `response` written to `file` after the `have` bytes it
    /// holds -- from its start where the answer is the `whole` file: how
    /// many bytes arrived, or what became of the transfer. A body its
    /// client's bound ended is said as slower than its share, with its
    /// bytes and their rate. A body cut short, or ended by that bound, whose
    /// bytes came at its share or faster -- over the most transfers the
    /// scheduler carried since it was `paced`, every host's -- `gained`,
    /// where the next request goes on from them ([`Paced::kept`]).
    pub(super) fn streamed(
        self: &Arc<Self>,
        host: &str,
        task: &Task,
        (file, path): (&mut File, &Path),
        mut response: atomos_http_agent::Answer,
        (whole, mut have, paced): (bool, u64, Paced),
    ) -> Result<u64, Outcome> {
        let wanted = &task.wanted;
        let (start, end) = if whole {
            (0, wanted.size)
        } else {
            (task.span.start, task.span.end)
        };
        let refused = |error| Outcome::Refused(files::io(path, error));
        if whole {
            file.set_len(0).map_err(refused)?;
        }
        file.seek(std::io::SeekFrom::Start(have)).map_err(refused)?;
        // No more than is left of what was asked: a byte past it is the
        // host's answer of another file.
        response.at_most(end - start - have);
        let mut reader = response.undecoded();
        let mut buffer = vec![0u8; CHUNK];
        let mut arrived = 0u64;
        let asked = end - start - have;
        let begun = Instant::now();
        let mut shared = paced.shared;
        loop {
            // Ordering: Relaxed -- a stop flag that is only polled; on seeing it the
            // transfer returns and reads nothing the setter wrote before the state
            // mutex is taken.
            if task.superseded.load(Ordering::Relaxed) {
                return Err(Outcome::Stopped);
            }
            let read = match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => read,
                Err(error) => {
                    let _ = file.flush();
                    let floor = self.settings.shared(shared);
                    let lost = |why| Outcome::Lost {
                        why,
                        gained: paced.gained(floor, arrived),
                    };
                    return Err(match atomos_http_agent::Unread::from(error) {
                        atomos_http_agent::Unread::Oversized { .. } => {
                            Outcome::Refused(Error::NotNamed {
                                url: task.url.clone(),
                                why: format!("more than its {} bytes", wanted.size),
                            })
                        }
                        atomos_http_agent::Unread::Late(_) => {
                            lost(slower(floor, (arrived, asked), begun.elapsed()))
                        }
                        // The body's own refusal -- stood still, cut short
                        // -- with how much of it came.
                        unread => lost(atomos_error::said(&unread)),
                    });
                }
            };
            file.write_all(&buffer[..read]).map_err(refused)?;
            have += read as u64;
            arrived += read as u64;
            shared = shared.max(self.arrived(host, Some(&wanted.sha256), read as u64));
        }
        if start + have < end {
            return Err(Outcome::Lost {
                why: format!("cut short after {}", came(arrived, begun.elapsed())),
                gained: paced.gained(self.settings.shared(shared), arrived),
            });
        }
        Ok(arrived)
    }

    /// The bytes at `url`, of at most `limit`: one request, on the caller's
    /// thread, its bytes counted as `host`'s, ended by the time `left` of
    /// its fetch ([`super::Settings::longest`]). Its body is given up where
    /// it stands still ([`super::Settings::still`]), or where it comes
    /// slower than [`super::Settings::slowest`] -- reckoned over the length
    /// the host names, or `limit` where it names none -- each said with
    /// how many bytes came.
    pub(super) fn answer(
        self: &Arc<Self>,
        client: &atomos_https::Client,
        host: &str,
        url: &str,
        (limit, left): (u64, Duration),
    ) -> Result<Vec<u8>, Again> {
        let started = Instant::now();
        let budget = body_budget_at(limit, self.settings.slowest, self.settings.body_at_least);
        let response = client
            .get(url)
            .within(attempt(budget).min(left))
            .call(atomos_http_agent::Bound::new(limit, budget));
        let mut body = self.body(host, url, response, limit)?;
        let mut bytes = Vec::new();
        match body.read_to_end(&mut bytes) {
            Ok(_) => {
                done(url, bytes.len(), started.elapsed(), None);
                Ok(bytes)
            }
            Err(error) => Err(body.given_up(&error)),
        }
    }

    /// `exchange` asked of its host as `host`'s, ended by the time `left`
    /// of its fetch, and its answer's body handed to `read` as it arrives,
    /// bounded as [`Inner::answer`] bounds a body; where the body was given
    /// up, why, and where `read` refused what came, that it is not what was
    /// asked for ([`Error::NotNamed`]).
    pub(super) fn exchanged(
        self: &Arc<Self>,
        client: &atomos_https::Client,
        host: &str,
        exchange: &Exchange<'_>,
        (left, read): (Duration, Reading<'_>),
    ) -> Result<(), Again> {
        let started = Instant::now();
        let (url, limit) = (exchange.url, exchange.limit);
        let budget = body_budget_at(limit, self.settings.slowest, self.settings.body_at_least);
        let within = attempt(budget).min(left);
        let bound = atomos_http_agent::Bound::new(limit, budget);
        let response = match exchange.body {
            None => exchange
                .headers
                .iter()
                .fold(client.get(url), |request, (name, value)| {
                    request.header(name, value)
                })
                .within(within)
                .call(bound),
            Some((media, body)) => exchange
                .headers
                .iter()
                .fold(
                    client.post(url).header("content-type", media),
                    |request, (name, value)| request.header(name, value),
                )
                .within(within)
                .send(body, bound),
        };
        let mut body = self.body(host, url, response, limit)?;
        match read(&mut body) {
            Ok(()) => {
                done(url, body.arrived, started.elapsed(), None);
                Ok(())
            }
            Err(error) => Err(body.lost.take().unwrap_or(Again::Final(Error::NotNamed {
                url: url.to_owned(),
                why: atomos_error::said(&error),
            }))),
        }
    }

    /// The body of `response`, the answer to a request of `url`, to be read
    /// within `limit` and counted as `host`'s ([`Body`]) -- or why it is
    /// asked again or refused: no answer, a redirect the scheme rule
    /// refuses, an answer that asks for a pause or failed on the host's
    /// side, one that is not the file.
    fn body(
        self: &Arc<Self>,
        host: &str,
        url: &str,
        response: Result<atomos_http_agent::Answer, Failure>,
        limit: u64,
    ) -> Result<Body<'_>, Again> {
        let response = response.map_err(|error| match failure(url, &error) {
            Outcome::Refused(error) => Again::Final(error),
            _ => Again::Again {
                why: atomos_error::said(&error),
                after: None,
                ending: Ending::Lost,
            },
        })?;
        redirected(&response.redirects(), false).map_err(Again::Final)?;
        let status = response.status();
        match status {
            200 => {}
            429 | 503 => {
                let after = paused_for(&response);
                return Err(Again::Again {
                    why: format!("answered {status}"),
                    after,
                    ending: Ending::Refused {
                        status,
                        retry_after: after.is_some(),
                    },
                });
            }
            500..=599 => {
                return Err(Again::Again {
                    why: format!("answered {status}"),
                    after: None,
                    ending: Ending::Answered,
                });
            }
            _ => {
                return Err(Again::Final(Error::Refused {
                    url: url.to_owned(),
                    status,
                }));
            }
        }
        let named = response
            .header("content-length")
            .and_then(|length| length.parse::<u64>().ok());
        let expected = named.unwrap_or(limit).min(limit);
        Ok(Body {
            inner: self,
            host: host.to_owned(),
            url: url.to_owned(),
            limit,
            expected,
            floor: body_budget_at(expected, self.settings.slowest, self.settings.body_at_least),
            began: Instant::now(),
            arrived: 0,
            reader: Box::new(response.undecoded()),
            lost: None,
        })
    }
}

/// What an exchange hands its answer's body to as it arrives: the caller's
/// reader, called anew for every attempt ([`super::Fetcher::exchange`]).
type Reading<'r> = &'r mut dyn FnMut(&mut dyn Read) -> Result<(), io::Error>;

/// The body of an answer as it arrives, read within its bound and counted
/// as its host's: a read fails, and says why in [`Body::lost`], where one
/// byte more than its limit comes, where the body stood still or was cut
/// short, and where it comes slower than the slowest waited out.
pub(super) struct Body<'a> {
    /// The scheduler, which counts what arrives.
    inner: &'a Arc<Inner>,
    /// The host it is counted as.
    host: String,
    /// Where it was asked for.
    url: String,
    /// The most it may be.
    limit: u64,
    /// What it is reckoned at: the length its host names, or its limit.
    expected: u64,
    /// How long `expected` bytes may take at the slowest rate.
    floor: Duration,
    /// When the body began.
    began: Instant,
    /// How many bytes came.
    arrived: u64,
    /// The answer's body, undecoded.
    reader: Box<dyn Read + 'a>,
    /// Why it was given up, once it was.
    lost: Option<Again>,
}

impl Body<'_> {
    /// Why it was given up, where a read of it failed with `error`.
    fn given_up(&mut self, error: &io::Error) -> Again {
        self.lost.take().unwrap_or(Again::Final(Error::Unfetched {
            url: self.url.clone(),
            why: atomos_error::said(error),
        }))
    }

    /// `again`, kept as why the body was given up, and the read's error.
    fn lost(&mut self, again: Again) -> io::Error {
        let error = io::Error::other(match &again {
            Again::Again { why, .. } => why.clone(),
            Again::Final(error) => atomos_error::said(error),
        });
        self.lost = Some(again);
        error
    }
}

impl Read for Body<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize, io::Error> {
        let read = match self.reader.read(buffer) {
            Ok(read) => read,
            Err(error) => {
                return Err(match atomos_http_agent::Unread::from(error) {
                    atomos_http_agent::Unread::Oversized { .. } => {
                        let limit = self.limit;
                        self.lost(Again::Final(Error::Unfetched {
                            url: self.url.clone(),
                            why: format!("longer than the {limit} bytes it may be"),
                        }))
                    }
                    // The body's own refusal -- stood still, late or cut
                    // short -- with how much of it came.
                    unread => self.lost(Again::Again {
                        why: atomos_error::said(&unread),
                        after: None,
                        ending: Ending::Lost,
                    }),
                });
            }
        };
        self.inner.arrived(&self.host, None, read as u64);
        self.arrived += read as u64;
        let took = self.began.elapsed();
        if read > 0 && took > self.floor && self.arrived < self.expected {
            let why = slower(
                self.inner.settings.slowest,
                (self.arrived, self.expected),
                took,
            );
            return Err(self.lost(Again::Again {
                why,
                after: None,
                ending: Ending::Lost,
            }));
        }
        Ok(read)
    }
}

/// When a body's request was made -- its request and answer's head count
/// against its pace --, how many transfers shared the line then, itself
/// among them, and whether its bytes are `kept`: the next request goes on
/// from them.
#[derive(Debug, Clone, Copy)]
pub(super) struct Paced {
    pub(super) asked: Instant,
    pub(super) shared: usize,
    pub(super) kept: bool,
}

impl Paced {
    /// Whether the `arrived` bytes of a body that ended before its end are
    /// kept and came at `floor` bytes a second or faster since its request
    /// was made: its request and answer's head counted, so the attempts
    /// that spend none take no longer, all told, than their bytes at the
    /// floor -- and each carried a read's [`CHUNK`] at least, so that a
    /// place that ends every answer after its first segment is asked no
    /// more often than its paced attempts allow.
    fn gained(self, floor: u64, arrived: u64) -> bool {
        self.kept && Self::paced(floor, arrived, self.asked.elapsed())
    }

    /// Whether `arrived` bytes in `took` are a [`CHUNK`] at least, and
    /// `floor` bytes a second or more.
    fn paced(floor: u64, arrived: u64, took: Duration) -> bool {
        arrived >= CHUNK as u64
            && u128::from(arrived) * 1_000 >= u128::from(floor) * took.as_millis()
    }
}

/// What the fetcher says at debug of a GET done: its address ([`URL`]),
/// the bytes that came ([`BYTES`]), the time they took ([`TOOK`]) and the
/// range asked, `from-to`, or `whole` ([`RANGE`]).
pub(super) const TRANSFER_DONE: &str = "a transfer done";

/// A GET of `url` done: `arrived` bytes in `took`, of the `range` asked,
/// where one was -- said ([`TRANSFER_DONE`]), the one place the fetcher
/// says so, of a range, a whole file or an answer read whole.
fn done(url: &str, arrived: impl std::fmt::Display, took: Duration, range: Option<&str>) {
    atomos_journal::event!(
        Debug,
        fields = &[
            (URL, url),
            (BYTES, arrived.to_string().as_str()),
            (TOOK, format!("{took:.1?}").as_str()),
            (RANGE, range.unwrap_or("whole")),
        ],
        TRANSFER_DONE
    );
}

/// What a body given up as slower than `floor` says: its bytes of all it
/// was `asked` to carry, the time they took and their rate.
fn slower(floor: u64, (arrived, asked): (u64, u64), took: Duration) -> String {
    let rate = rate(arrived, took);
    format!(
        "slower than {floor} bytes a second: {arrived} of {asked} bytes came in {took:.1?}, \
         {rate} bytes a second"
    )
}

/// The bytes of a body that ended before its end, said: how many came, in
/// how long, and their rate.
fn came(arrived: u64, took: Duration) -> String {
    let rate = rate(arrived, took);
    format!("{arrived} bytes in {took:.1?}, {rate} bytes a second")
}

/// `arrived` bytes in `took`, in bytes a second: whole milliseconds, one
/// at least.
fn rate(arrived: u64, took: Duration) -> u128 {
    u128::from(arrived) * 1_000 / took.as_millis().max(1)
}

/// How long `response`'s `Retry-After` asks to wait, at most
/// [`RETRY_AFTER_MOST`]: none where it names nothing that reads.
fn paused_for(response: &atomos_http_agent::Answer) -> Option<Duration> {
    let text = response.header("retry-after")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let seconds = atomos_http::retry_after(text, now)?;
    Some(Duration::from_secs(seconds).min(RETRY_AFTER_MOST))
}

/// What a request that brought no answer comes to: a redirect refused --
/// to plain HTTP from an HTTPS host's, past
/// [`REDIRECTS`](super::REDIRECTS), or to an address no request is made to
/// -- is the place's answer, and so is a proxy's refusal that a request made again
/// would meet again ([`atomos_https::refused_by_proxy`]: a tunnel refused with a
/// `4xx`, a forward proxy's `407`, a request it is not asked); any other is
/// a transfer lost.
fn failure(url: &str, error: &Failure) -> Outcome {
    match error {
        // Each says its own bound: the redirects followed, HTTPS alone.
        Failure::Insecure { .. } | Failure::Redirects { .. } | Failure::Unlocated { .. } => {
            Outcome::Refused(Error::Unfetched {
                url: url.to_owned(),
                why: atomos_error::said(error),
            })
        }
        _ if atomos_https::refused_by_proxy(error) => Outcome::Refused(Error::Unfetched {
            url: url.to_owned(),
            why: atomos_error::said(error),
        }),
        _ => Outcome::Lost {
            why: atomos_error::said(error),
            gained: false,
        },
    }
}

/// Whether the redirects `history` names -- every address asked, in order
/// -- may be followed: never from HTTPS to plain
/// HTTP, and to another scheme at all only where a `hashed` file is
/// fetched, whose hash holds what comes back whatever carried it.
fn redirected(history: &[String], hashed: bool) -> Result<(), Error> {
    for pair in history.windows(2) {
        let (from, to) = (scheme_of(&pair[0]), scheme_of(&pair[1]));
        let downgrade = from.as_deref() == Some("https") && to.as_deref() != Some("https");
        if downgrade || (from != to && !hashed) {
            return Err(Error::Redirected {
                from: pair[0].clone(),
                to: pair[1].clone(),
                downgrade,
            });
        }
    }
    Ok(())
}

/// The scheme of `address`, one of an answer's redirects, read by
/// atomos-uri's one reader of URI references, in lower case: none where it
/// names none or reads as no URI reference.
fn scheme_of(address: &str) -> Option<String> {
    Some(Reference::read(address).ok()?.scheme()?.to_owned())
}

/// The whole file `file`, at `path`, held to `wanted`'s hash as it is on
/// disk and kept in its place where it is the file named and `lock` still
/// held ([`files::verified`]), and said either way: with whether a range
/// was asked and the whole file given.
fn verdict(
    (file, path): (&mut File, &Path),
    wanted: &Wanted,
    lock: &Lock,
    ignored_range: bool,
) -> Outcome {
    match files::verified(file, path, wanted, lock) {
        Ok(kept) => Outcome::Whole {
            kept,
            ignored_range,
        },
        Err(error) => Outcome::Refused(error),
    }
}

/// A host's client, under the archive's policy ([`ARCHIVE`]), keeping up to
/// `most` connections to one host between requests, each request through
/// the proxy of `proxies` for the scheme of its address, a redirect's
/// included: at most [`REDIRECTS`](super::REDIRECTS) redirects followed,
/// and for an HTTPS host's none to anything but HTTPS -- a plain-HTTP
/// host's over plain HTTP too ([`PLAIN_MIRROR`]) -- and each wait for input given up once nothing
/// has arrived for `still` ([`atomos_http_agent::stood_still`]), every
/// chain judged as `checked` says.
pub(super) fn client(
    most: usize,
    proxies: atomos_https::Proxies,
    (https, still): (bool, Duration),
    checked: Checked,
) -> atomos_https::Client {
    let policy = if https { ARCHIVE } else { PLAIN_MIRROR };
    atomos_https::Client::through(policy, proxies, (most, still), checked)
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    use atomos_http_agent::{Failure, Step};
    use atomos_testkit::hosted::{Fault, Hosted};
    use atomos_testkit::published::{Document, Published};
    use atomos_testkit::timeout::Timeout;

    use super::super::files::{self, Hashed, Lock};
    use super::super::range::Span;
    use super::super::tests::{scheduler, unchecked};
    use super::super::{
        CHUNK, Error, HOST_CONNECTIONS_CHANGED, HOST_RANGES_NOT_RELIED_ON, Outcome, REDIRECTS,
        Settings, TRANSFER_BEGUN_ANEW, Task, Wanted, host_of,
    };
    use super::{Again, Paced, client, failure, redirected, verdict};
    use crate::client::BODY_AT_LEAST;

    const URL: &str = "http://archive.test/a.deb";

    fn scratch() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("atomos-fetch-transfer-")
            .tempdir()
            .expect("a directory of the test's own")
    }

    fn wanted_in(directory: &Path, url: &str, content: &[u8]) -> Wanted {
        let sha256 = atomos_hexadecimal::encode(atomos_cryptography::digest::content(content));
        Wanted {
            sources: vec![url.to_owned()],
            into: directory.join(format!("{sha256}.deb")),
            sha256,
            size: content.len() as u64,
            need: 1,
        }
    }

    /// The task of `wanted`'s one range, holding `lock` where it is given.
    fn task_of(wanted: &Wanted, lock: Option<Arc<Lock>>) -> Task {
        Task {
            url: wanted.sources[0].clone(),
            wanted: wanted.clone(),
            cut: 0,
            span: Span {
                start: 0,
                end: wanted.size,
            },
            path: files::partial(wanted, 0),
            started: std::time::Instant::now(),
            ranged: false,
            ranges: true,
            shared: 1,
            lock,
            superseded: Arc::default(),
        }
    }

    /// A body cut short gained where its bytes came at the floor's rate or
    /// faster, a read's chunk at least: so the attempts that spend none
    /// carry the range's bytes at the floor between them, and end with it,
    /// and a place that resets after a segment spends its attempts.
    #[test]
    fn a_body_cut_short_gained_where_its_bytes_came_at_the_floor() {
        let second = std::time::Duration::from_secs(1);
        let chunk = CHUNK as u64;
        assert!(Paced::paced(chunk, chunk, second));
        assert!(!Paced::paced(chunk + 1, chunk, second), "below the floor");
        assert!(Paced::paced(8_192, chunk, std::time::Duration::ZERO));
        assert!(
            !Paced::paced(8_192, chunk - 1, std::time::Duration::ZERO),
            "less than a read's chunk, however fast"
        );
        assert!(Paced::paced(1, u64::MAX, second * 1_000_000));
    }

    #[test]
    fn a_redirect_is_followed_within_its_scheme_and_up_to_https_only_for_a_hashed_file() {
        let asked = |addresses: &[&str]| -> Vec<String> {
            addresses
                .iter()
                .map(|address| (*address).to_owned())
                .collect()
        };
        assert!(
            redirected(&asked(&["http://a.test/f"]), false).is_ok(),
            "no redirect"
        );
        let within = asked(&["http://a.test/f", "http://b.test/f"]);
        assert!(redirected(&within, false).is_ok());
        let up = asked(&["http://a.test/f", "https://a.test/f"]);
        assert!(redirected(&up, true).is_ok(), "a hash holds it");
        assert!(matches!(
            redirected(&up, false),
            Err(Error::Redirected {
                downgrade: false,
                ..
            })
        ));
        let down = asked(&["https://a.test/f", "http://a.test/f"]);
        assert!(matches!(
            redirected(&down, true),
            Err(Error::Redirected { from, to, downgrade: true })
                if from == "https://a.test/f" && to == "http://a.test/f"
        ));
        // Held at every hop: up and down again is down.
        let again = asked(&["http://a.test/f", "https://b.test/f", "http://c.test/f"]);
        assert!(matches!(
            redirected(&again, true),
            Err(Error::Redirected { from, to, downgrade: true })
                if from == "https://b.test/f" && to == "http://c.test/f"
        ));
    }

    /// A redirect past the most, or down to plain HTTP from an HTTPS host's,
    /// and one to an address no request is made to, are the place's answer,
    /// said as the client said them; a timeout is asked again. Technique:
    /// partition of the failures. Oracle: the outcomes.
    #[test]
    fn the_scheme_of_a_redirect_is_read_in_any_case_beside_an_ipv6_host() {
        let asked = |addresses: &[&str]| -> Vec<String> {
            addresses
                .iter()
                .map(|address| (*address).to_owned())
                .collect()
        };
        // An IPv6 literal's colons are no scheme's or port's: within https.
        let literal = asked(&["https://[2001:db8::1]/f", "HTTPS://[2001:db8::1]:8443/f"]);
        assert!(redirected(&literal, false).is_ok());
        // An address that reads as no URI names no scheme: down from https.
        let unread = asked(&["https://[2001:db8::1]/f", "https://[2001:db8::1/f"]);
        assert!(matches!(
            redirected(&unread, true),
            Err(Error::Redirected {
                downgrade: true,
                ..
            })
        ));
    }

    #[test]
    fn a_redirect_refused_is_final_and_a_timeout_asked_again() {
        let at = || "a.test:443".to_owned();
        for (refused, said) in [
            (
                Failure::Redirects {
                    at: at(),
                    most: REDIRECTS,
                },
                format!(
                    "a.test:443 redirected the request once more after {REDIRECTS} redirects, \
                     the most its program follows"
                ),
            ),
            (
                Failure::Insecure {
                    host: "a.test".to_owned(),
                },
                "the address of a.test is a plain HTTP one, and the request is made over HTTPS \
                 alone"
                    .to_owned(),
            ),
        ] {
            assert!(matches!(
                failure(URL, &refused),
                Outcome::Refused(Error::Unfetched { why, .. }) if why == said
            ));
        }
        let unlocated = Failure::Unlocated {
            at: at(),
            cause: atomos_http_agent::Unaddressed::Scheme,
        };
        assert!(matches!(
            failure(URL, &unlocated),
            Outcome::Refused(Error::Unfetched { why, .. })
                if why == "a.test:443 redirected the request to an address no request is made to: \
                           it is no absolute http or https address"
        ));
        let late = Failure::Late(atomos_http_agent::Late {
            at: at(),
            step: Step::Answer,
            given: atomos_http_agent::Given::Step(std::time::Duration::from_secs(30)),
            came: None,
        });
        assert!(matches!(
            failure(URL, &late),
            Outcome::Lost { why, .. } if why == "a.test:443 had not begun its answer within 30 s"
        ));
    }

    /// An HTTPS host's client asks over HTTPS alone -- a plain address is
    /// refused before anything is sent -- and a plain-HTTP host's over plain
    /// HTTP too, where it finds nobody listening.
    #[test]
    fn an_https_host_is_asked_over_https_alone_and_a_plain_host_over_http_too() {
        let (_held, at) = atomos_testkit::listening::refusing();
        let address = format!("http://{at}/debian/dists/stable/InRelease");
        let asked = |https| {
            client(
                1,
                atomos_https::Proxies::default(),
                (https, super::super::STILL),
                unchecked(),
            )
            .get(&address)
            .call(atomos_http_agent::Bound::new(0, BODY_AT_LEAST))
            .expect_err("nobody listens")
        };
        let refused = asked(true);
        assert!(
            matches!(refused, Failure::Insecure { .. }),
            "{}",
            atomos_error::said(&refused)
        );
        let unanswered = asked(false);
        assert!(
            !matches!(unanswered, Failure::Insecure { .. }),
            "{}",
            atomos_error::said(&unanswered)
        );
    }

    #[test]
    fn a_proxy_s_lasting_refusal_is_final_and_its_failure_to_reach_the_target_is_lost() {
        let refusal = |error: atomos_https::Untunnelled| {
            Failure::Proxy(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                error,
            ))
        };
        let proxy = || "http://proxy.test:3128".to_owned();
        for lasting in [
            refusal(atomos_https::Untunnelled::Refused {
                proxy: proxy(),
                status: 403,
                line: "HTTP/1.1 403 Forbidden".to_owned(),
            }),
            refusal(atomos_https::Untunnelled::Unauthorised {
                proxy: proxy(),
                line: "HTTP/1.1 407 Proxy Authentication Required".to_owned(),
            }),
            Failure::Proxy(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                atomos_https::Unforwarded::Unauthorised {
                    proxy: proxy(),
                    line: "HTTP/1.1 407 Proxy Authentication Required".to_owned(),
                },
            )),
            Failure::Proxy(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                atomos_https::Unforwarded::Lineless { proxy: proxy() },
            )),
        ] {
            assert!(
                matches!(
                    failure(URL, &lasting),
                    Outcome::Refused(Error::Unfetched { ref why, .. })
                        if why.contains("the proxy http://proxy.test:3128")
                ),
                "{lasting:?}"
            );
        }
        let unreached = refusal(atomos_https::Untunnelled::Refused {
            proxy: proxy(),
            status: 502,
            line: "HTTP/1.1 502 Bad Gateway".to_owned(),
        });
        assert!(matches!(failure(URL, &unreached), Outcome::Lost { .. }));
    }

    #[test]
    fn a_file_hashed_whole_is_kept_where_it_is_the_one_named_and_its_place_can_be_had() {
        let directory = scratch();
        let content = b"hashed on disk";
        let path = directory.path().join("partial");
        std::fs::write(&path, content).expect("arrived");
        let mut file = std::fs::File::open(&path).expect("opened");
        // Its place in a directory that is not there: said with the place.
        let mut wanted = wanted_in(directory.path(), URL, content);
        let lock = files::locked(&wanted).expect("looked").expect("free");
        wanted.into = directory.path().join("missing").join("a.deb");
        assert!(matches!(
            verdict((&mut file, &path), &wanted, &lock, false),
            Outcome::Refused(Error::Io { path, .. }) if path == wanted.into
        ));
        // Another file's hash: nothing kept, and whether a range was asked
        // for said.
        let other = wanted_in(directory.path(), URL, b"another file!!");
        assert!(matches!(
            verdict((&mut file, &path), &other, &lock, true),
            Outcome::Whole {
                kept: Hashed::Other(_),
                ignored_range: true
            }
        ));
    }

    #[test]
    fn a_file_another_build_holds_is_busy_one_it_kept_is_present_and_a_cut_superseded_asks_nothing()
    {
        let directory = scratch();
        let content = b"held, kept, superseded";
        let wanted = wanted_in(directory.path(), URL, content);
        let inner = scheduler(Settings::default());
        let client = client(
            1,
            atomos_https::Proxies::default(),
            (false, super::super::STILL),
            unchecked(),
        );
        let host = host_of(URL);
        let task = task_of(&wanted, None);
        let holder = files::locked(&wanted).expect("looked").expect("free");
        // Held by another build, which wrote three bytes so far.
        std::fs::write(files::partial(&wanted, 0), b"hel").expect("written");
        assert!(matches!(
            inner.transfer(&client, &host, &task),
            (Outcome::Busy(3), None)
        ));
        // Held, and the file in its place: kept by its holder.
        std::fs::write(&wanted.into, content).expect("kept");
        assert!(matches!(
            inner.transfer(&client, &host, &task),
            (Outcome::Present, None)
        ));
        // Released: taken, and the file found in its place.
        drop(holder);
        let (outcome, lock) = inner.transfer(&client, &host, &task);
        assert!(matches!(outcome, Outcome::Present) && lock.is_some());
        // Its cut superseded before it began: nothing asked.
        std::fs::remove_file(&wanted.into).expect("taken away");
        let superseded = Task {
            lock,
            superseded: Arc::new(AtomicBool::new(true)),
            ..task
        };
        assert!(matches!(
            inner.transfer(&client, &host, &superseded),
            (Outcome::Stopped, Some(_))
        ));
    }

    #[test]
    fn a_redirect_down_to_plain_http_or_to_another_scheme_for_a_file_no_hash_holds_is_refused() {
        let published = Published::start();
        let hosted = Hosted::start();
        let content = b"redirected up and down again".to_vec();
        hosted.host("/pool/a.deb", content.clone(), Fault::default());
        let moved = |to: String| Fault {
            moved_to: Some(to),
            ..Fault::default()
        };
        // Up to HTTPS, and down again to plain HTTP.
        published.publish(
            "/down",
            Document {
                status: Some(301),
                location: Some(hosted.url("/pool/a.deb")),
                ..Document::default()
            },
        );
        hosted.host("/up.deb", Vec::new(), moved(published.url("/down")));
        // A plain-HTTP host's client, as the scheduler makes it, trusting the
        // publisher alone.
        let client = atomos_https::Client::trusting_only(
            atomos_http_agent::policy::PLAIN_MIRROR,
            published.pem(),
            atomos_cryptography::tls::revocation::Authority::Project,
            unchecked(),
        )
        .expect("a client trusting the publisher alone");
        let directory = scratch();
        let wanted = wanted_in(directory.path(), &hosted.url("/up.deb"), &content);
        let lock = Arc::new(files::locked(&wanted).expect("looked").expect("free"));
        let task = task_of(&wanted, Some(Arc::clone(&lock)));
        let inner = scheduler(Settings::default());
        let host = host_of(&task.url);
        let outcome = inner.ranged(&client, &host, (&task, &lock));
        assert!(
            matches!(
                &outcome,
                Outcome::Refused(Error::Redirected {
                    downgrade: true,
                    ..
                })
            ),
            "{outcome:?}"
        );
        assert!(!files::present(&wanted), "nothing kept");
        // A small file no hash holds is not taken from another scheme.
        published.publish(
            "/InRelease",
            Document {
                body: b"Suite: sid\n".to_vec(),
                ..Document::default()
            },
        );
        hosted.host("/InRelease", Vec::new(), moved(published.url("/InRelease")));
        assert!(matches!(
            inner.answer(
                &client,
                &host,
                &hosted.url("/InRelease"),
                (64, Timeout::Answer.duration())
            ),
            Err(Again::Final(Error::Redirected {
                downgrade: false,
                ..
            }))
        ));
    }

    /// A place whose ranges cannot be relied on is asked for whole files
    /// from then on, and a file that went on from an earlier transfer's
    /// bytes and came out other than named is fetched anew once; each is
    /// said, on the thread that decides it, as it is decided.
    #[test]
    fn a_place_s_ranges_given_up_and_a_resumed_file_fetched_anew_are_each_said() {
        let directory = scratch();
        let wanted = wanted_in(directory.path(), URL, b"one range");
        let host = host_of(URL);
        let inner = scheduler(Settings::default());
        let log = atomos_testkit::heard::listen();
        let mut state = inner.lock();
        // Counted as having every worker it could want: what is queued
        // stays queued, for the test to take.
        inner.lane(&mut state.lanes, &host).workers = usize::MAX;
        state.askers.entry(1).or_default();
        inner.enqueue(&mut state, wanted.clone(), (1, false));
        let job = state
            .lanes
            .get_mut(&host)
            .and_then(|lane| lane.queue.pop())
            .expect("its first range queued");
        inner.settle(&mut state, (&host, &job), Outcome::Unranged, None);
        assert!(!state.lanes[&host].ranges, "whole files from now");
        let entry = state.files.get_mut(&wanted.sha256).expect("still wanted");
        entry.resumed = true;
        inner.verified(
            &mut state,
            &wanted.sha256,
            Hashed::Other("another".to_owned()),
            URL,
        );
        let entry = &state.files[&wanted.sha256];
        assert!(entry.refetched && !entry.resumed, "fetched anew, once");
        drop(state);
        // Every line but a change of the host's connections, by its debug
        // line's text, with its fields.
        let said: Vec<(String, Vec<(String, String)>)> = log
            .said()
            .into_iter()
            .filter(|line| !line.is_debug(HOST_CONNECTIONS_CHANGED))
            .map(|line| (line.text, line.fields))
            .collect();
        assert_eq!(
            said,
            [
                (
                    HOST_RANGES_NOT_RELIED_ON.to_owned(),
                    vec![("ATOMOS_HOST".to_owned(), host)]
                ),
                (
                    TRANSFER_BEGUN_ANEW.to_owned(),
                    vec![("ATOMOS_URL".to_owned(), URL.to_owned())]
                ),
            ]
        );
    }
}
