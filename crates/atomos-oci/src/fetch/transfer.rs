// SPDX-License-Identifier: Apache-2.0

//! One request of the scheduler's: a range of a file streamed into its
//! partial file, or a small file read whole -- its answer judged as
//! [`super::range::judged`] says, its redirects held to the scheme rule,
//! and a host's `Retry-After` read where it asks for a pause.

use std::fs::File;
use std::io::{Read as _, Seek as _, Write as _};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use ureq::ResponseExt as _;

use super::controller::Ending;
use super::files::{self, Lock};
use super::range::{self, Answer, Asked};
use super::{CHUNK, Error, Inner, Outcome, REDIRECTS, RETRY_AFTER_MOST, Task, Wanted};
use crate::client::{Remembering, body_budget_at};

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
        agent: &ureq::Agent,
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
        (self.ranged(agent, host, (task, &lock)), Some(lock))
    }

    /// [`Inner::transfer`], the lock held.
    #[expect(
        clippy::disallowed_methods,
        reason = "configures one request of an agent atomos-https made; an agent's own configuration is atomos-https's (CONTRIBUTING.md §5d rule 38)"
    )]
    fn ranged(
        self: &Arc<Self>,
        agent: &ureq::Agent,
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
        let budget = body_budget_at(
            task.span.end - from,
            self.settings.slowest,
            self.settings.body_at_least,
        );
        let mut request = agent
            .get(&task.url)
            .config()
            .timeout_recv_body(Some(budget))
            .build();
        if ranged {
            request = request.header(
                "Range",
                format!("bytes={from}-{}", task.span.end.saturating_sub(1)),
            );
        }
        let mut response = match request.call() {
            Ok(response) => response,
            Err(error) => return failure(&task.url, &error, budget),
        };
        if let Err(error) = redirected(response.get_redirect_history(), true) {
            return Outcome::Refused(error);
        }
        let status = response.status().as_u16();
        let asked = Asked {
            span: task.span,
            from,
            size: wanted.size,
            ranged,
        };
        let content_range = header(&response, "content-range");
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
        let streamed = self.streamed(host, task, (&mut file, &path), &mut response, (whole, have));
        let arrived = match streamed {
            Ok(arrived) => arrived,
            Err(outcome) => return outcome,
        };
        let range = if ranged && !whole {
            format!(" (bytes {from}-{})", task.span.end - 1)
        } else {
            String::new()
        };
        let (url, took) = (&task.url, started.elapsed());
        tracing::debug!("GET {url}: {arrived} bytes in {took:.1?}{range}");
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
    /// many bytes arrived, or what became of the transfer.
    pub(super) fn streamed(
        self: &Arc<Self>,
        host: &str,
        task: &Task,
        (file, path): (&mut File, &Path),
        response: &mut ureq::http::Response<ureq::Body>,
        (whole, mut have): (bool, u64),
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
        let mut reader = response
            .body_mut()
            .with_config()
            .limit((end - start - have).saturating_add(1))
            .reader();
        let mut buffer = vec![0u8; CHUNK];
        let mut arrived = 0u64;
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
                    let why = match atomos_https::stood_still(&error) {
                        Some(after) => {
                            format!("stood still: nothing came for {after:?} after {arrived} bytes")
                        }
                        None => format!(
                            "cut short after {arrived} bytes: {}",
                            atomos_error::said(&error)
                        ),
                    };
                    return Err(Outcome::Lost { why });
                }
            };
            if start + have + read as u64 > end {
                return Err(Outcome::Refused(Error::NotNamed {
                    url: task.url.clone(),
                    why: format!("more than its {} bytes", wanted.size),
                }));
            }
            file.write_all(&buffer[..read]).map_err(refused)?;
            have += read as u64;
            arrived += read as u64;
            self.arrived(host, Some(&wanted.sha256), read as u64);
        }
        if start + have < end {
            return Err(Outcome::Lost {
                why: format!("cut short after {arrived} bytes"),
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
    #[expect(
        clippy::disallowed_methods,
        reason = "configures one request of an agent atomos-https made; an agent's own configuration is atomos-https's (CONTRIBUTING.md §5d rule 38)"
    )]
    pub(super) fn answer(
        self: &Arc<Self>,
        agent: &ureq::Agent,
        host: &str,
        url: &str,
        (limit, left): (u64, Duration),
    ) -> Result<Vec<u8>, Again> {
        let started = Instant::now();
        let budget = body_budget_at(limit, self.settings.slowest, self.settings.body_at_least);
        let mut response = agent
            .get(url)
            .config()
            .timeout_global(Some(left))
            .timeout_recv_body(Some(budget))
            .build()
            .call()
            .map_err(|error| match failure(url, &error, budget) {
                Outcome::Refused(error) => Again::Final(error),
                _ => Again::Again {
                    why: said(&error, budget),
                    after: None,
                    ending: Ending::Lost,
                },
            })?;
        redirected(response.get_redirect_history(), false).map_err(Again::Final)?;
        let status = response.status().as_u16();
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
        let body = self.read_whole(host, url, &mut response, limit)?;
        tracing::debug!(
            "GET {url}: {} bytes in {:.1?}",
            body.len(),
            started.elapsed()
        );
        Ok(body)
    }

    /// The body of `response`, from `url`, of at most `limit` bytes, read
    /// whole and counted as `host`'s as it comes: or why not, with how many
    /// bytes came -- one more than `limit`, a body that stood still, one
    /// slower than the slowest waited out, one cut short.
    fn read_whole(
        self: &Arc<Self>,
        host: &str,
        url: &str,
        response: &mut ureq::http::Response<ureq::Body>,
        limit: u64,
    ) -> Result<Vec<u8>, Again> {
        let began = Instant::now();
        let named = response.body().content_length();
        let expected = named.unwrap_or(limit).min(limit);
        let floor = body_budget_at(expected, self.settings.slowest, self.settings.body_at_least);
        let lost = |why: String| Again::Again {
            why,
            after: None,
            ending: Ending::Lost,
        };
        // One byte past the limit: a body of the limit itself is read, and
        // one byte more is refused.
        let mut reader = response
            .body_mut()
            .with_config()
            .limit(limit.saturating_add(1))
            .reader();
        let mut body = Vec::new();
        let mut buffer = vec![0u8; CHUNK];
        loop {
            let read = match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => read,
                Err(error) => {
                    let came = body.len();
                    return Err(match atomos_https::stood_still(&error) {
                        Some(after) => lost(format!(
                            "stood still: nothing came for {after:?} after {came} bytes"
                        )),
                        None => lost(format!(
                            "cut short after {came} bytes: {}",
                            atomos_error::said(&error)
                        )),
                    });
                }
            };
            body.extend_from_slice(&buffer[..read]);
            self.arrived(host, None, read as u64);
            if body.len() as u64 > limit {
                return Err(Again::Final(Error::Unfetched {
                    url: url.to_owned(),
                    why: format!("longer than the {limit} bytes it may be"),
                }));
            }
            let took = began.elapsed();
            if took > floor && (body.len() as u64) < expected {
                return Err(lost(format!(
                    "slower than {} bytes a second: {} of {expected} bytes came in {took:.1?}",
                    self.settings.slowest,
                    body.len()
                )));
            }
        }
        Ok(body)
    }
}

/// The value of `response`'s header `name`, where it is text.
fn header(response: &ureq::http::Response<ureq::Body>, name: &str) -> Option<String> {
    response
        .headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

/// How long `response`'s `Retry-After` asks to wait, at most
/// [`RETRY_AFTER_MOST`]: none where it names nothing that reads.
fn paused_for(response: &ureq::http::Response<ureq::Body>) -> Option<Duration> {
    let text = header(response, "retry-after")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let seconds = atomos_https::retry_after(&text, now)?;
    Some(Duration::from_secs(seconds).min(RETRY_AFTER_MOST))
}

/// What a request that brought no answer comes to: a redirect refused --
/// to plain HTTP from an HTTPS host's, or past [`REDIRECTS`] -- is the
/// place's answer, and so is a proxy's refusal that a request made again
/// would meet again ([`atomos_https::refused_by_proxy`]: a tunnel refused
/// with a `4xx`, a forward proxy's `407`, a request it is not asked); any
/// other is a transfer lost.
fn failure(url: &str, error: &ureq::Error, budget: Duration) -> Outcome {
    match error {
        ureq::Error::RequireHttpsOnly(_) | ureq::Error::TooManyRedirects => {
            Outcome::Refused(Error::Unfetched {
                url: url.to_owned(),
                why: format!(
                    "{}: atomos follows at most {REDIRECTS} redirects, never from HTTPS to plain HTTP",
                    said(error, budget)
                ),
            })
        }
        _ if atomos_https::refused_by_proxy(error) => Outcome::Refused(Error::Unfetched {
            url: url.to_owned(),
            why: said(error, budget),
        }),
        _ => Outcome::Lost {
            why: said(error, budget),
        },
    }
}

/// Whether the redirects `history` names -- every address asked, in order
/// -- may be followed: never from HTTPS to plain
/// HTTP, and to another scheme at all only where a `hashed` file is
/// fetched, whose hash holds what comes back whatever carried it.
fn redirected(history: Option<&[ureq::http::Uri]>, hashed: bool) -> Result<(), Error> {
    for pair in history.unwrap_or_default().windows(2) {
        let (from, to) = (pair[0].scheme_str(), pair[1].scheme_str());
        let downgrade = from == Some("https") && to != Some("https");
        if downgrade || (from != to && !hashed) {
            return Err(Error::Redirected {
                from: pair[0].to_string(),
                to: pair[1].to_string(),
                downgrade,
            });
        }
    }
    Ok(())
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

/// An agent of the archive's patience, keeping up to `most` connections to
/// one host between requests, each request through the proxy of `proxies`
/// for the scheme of its address, a redirect's included: at most
/// [`REDIRECTS`] redirects followed, each recorded, and for an HTTPS host's
/// none to anything but HTTPS.
pub(super) fn agent(
    most: usize,
    proxies: atomos_https::Proxies,
    (https, still): (bool, Duration),
) -> ureq::Agent {
    atomos_https::agent_standing_still(
        crate::client::config(https)
            .max_redirects(REDIRECTS)
            .save_redirect_history(true)
            .max_idle_connections_per_host(most)
            .max_idle_connections(most * 8),
        Remembering::default(),
        proxies,
        still,
    )
}

/// What the client said, as a person reads it.
fn said(error: &ureq::Error, budget: Duration) -> String {
    match error {
        ureq::Error::Timeout(ureq::Timeout::Resolve) => {
            format!("no name lookup in {:?}", crate::client::RESOLVE)
        }
        ureq::Error::Timeout(ureq::Timeout::Connect | ureq::Timeout::SendRequest) => {
            format!("no connection in {:?}", crate::client::CONNECT)
        }
        ureq::Error::Timeout(ureq::Timeout::RecvResponse) => {
            format!("no answer in {:?}", crate::client::ANSWER)
        }
        ureq::Error::Timeout(ureq::Timeout::RecvBody) => format!("not all of it in {budget:?}"),
        ureq::Error::Timeout(ureq::Timeout::Global) => {
            "not had in the time its fetch is given".to_owned()
        }
        other => atomos_error::said(other),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    use atomos_testkit::hosted::{Fault, Hosted};
    use atomos_testkit::published::{Document, Published};
    use atomos_testkit::timeout::Timeout;

    use super::super::files::{self, Hashed, Lock};
    use super::super::range::Span;
    use super::super::{Error, Inner, Outcome, REDIRECTS, Task, Wanted, host_of};
    use super::{Again, agent, failure, redirected, said, verdict};
    use crate::client::{ANSWER, BODY_AT_LEAST, CONNECT, RESOLVE};

    const URL: &str = "http://archive.test/a.deb";

    fn scratch() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("atomos-fetch-transfer-")
            .tempdir()
            .expect("a directory of the test's own")
    }

    fn wanted_in(directory: &Path, url: &str, content: &[u8]) -> Wanted {
        let sha256 = hex::encode(atomos_cryptography::digest::sha256(content));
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
            lock,
            superseded: Arc::default(),
        }
    }

    #[test]
    fn a_redirect_is_followed_within_its_scheme_and_up_to_https_only_for_a_hashed_file() {
        let uri = |text: &str| text.parse::<ureq::http::Uri>().expect("an address");
        assert!(redirected(None, false).is_ok(), "no redirect");
        let within = [uri("http://a.test/f"), uri("http://b.test/f")];
        assert!(redirected(Some(&within), false).is_ok());
        let up = [uri("http://a.test/f"), uri("https://a.test/f")];
        assert!(redirected(Some(&up), true).is_ok(), "a hash holds it");
        assert!(matches!(
            redirected(Some(&up), false),
            Err(Error::Redirected {
                downgrade: false,
                ..
            })
        ));
        let down = [uri("https://a.test/f"), uri("http://a.test/f")];
        assert!(matches!(
            redirected(Some(&down), true),
            Err(Error::Redirected { from, to, downgrade: true })
                if from == "https://a.test/f" && to == "http://a.test/f"
        ));
    }

    #[test]
    fn what_the_client_says_names_the_step_that_took_too_long() {
        let budget = BODY_AT_LEAST;
        let timeout = |step| said(&ureq::Error::Timeout(step), budget);
        assert_eq!(
            timeout(ureq::Timeout::Resolve),
            format!("no name lookup in {RESOLVE:?}")
        );
        for step in [ureq::Timeout::Connect, ureq::Timeout::SendRequest] {
            assert_eq!(timeout(step), format!("no connection in {CONNECT:?}"));
        }
        assert_eq!(
            timeout(ureq::Timeout::RecvResponse),
            format!("no answer in {ANSWER:?}")
        );
        assert_eq!(
            timeout(ureq::Timeout::RecvBody),
            format!("not all of it in {budget:?}")
        );
        // The whole fetch's own time, which no step names.
        assert_eq!(
            timeout(ureq::Timeout::Global),
            "not had in the time its fetch is given"
        );
        // A redirect past the most is the place's answer; a timeout is
        // asked again.
        assert!(matches!(
            failure(URL, &ureq::Error::TooManyRedirects, budget),
            Outcome::Refused(Error::Unfetched { why, .. })
                if why.contains(&format!("at most {REDIRECTS} redirects"))
        ));
        assert!(matches!(
            failure(
                URL,
                &ureq::Error::Timeout(ureq::Timeout::RecvResponse),
                budget
            ),
            Outcome::Lost { .. }
        ));
    }

    #[test]
    fn a_proxy_s_lasting_refusal_is_final_and_its_failure_to_reach_the_target_is_lost() {
        let budget = BODY_AT_LEAST;
        let refusal = |error: atomos_https::Untunnelled| {
            ureq::Error::Io(std::io::Error::new(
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
            ureq::Error::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                atomos_https::Unforwarded::Unauthorised {
                    proxy: proxy(),
                    line: "HTTP/1.1 407 Proxy Authentication Required".to_owned(),
                },
            )),
            ureq::Error::Io(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                atomos_https::Unforwarded::Lineless,
            )),
        ] {
            assert!(
                matches!(
                    failure(URL, &lasting, budget),
                    Outcome::Refused(Error::Unfetched { ref why, .. })
                        if why.contains("the proxy http://proxy.test:3128")
                            || why.contains("request line")
                ),
                "{lasting:?}"
            );
        }
        let unreached = refusal(atomos_https::Untunnelled::Refused {
            proxy: proxy(),
            status: 502,
            line: "HTTP/1.1 502 Bad Gateway".to_owned(),
        });
        assert!(matches!(
            failure(URL, &unreached, budget),
            Outcome::Lost { .. }
        ));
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
        let inner = Arc::new(Inner::default());
        let agent = agent(
            1,
            atomos_https::Proxies::default(),
            (false, super::super::STILL),
        );
        let host = host_of(URL);
        let task = task_of(&wanted, None);
        let holder = files::locked(&wanted).expect("looked").expect("free");
        // Held by another build, which wrote three bytes so far.
        std::fs::write(files::partial(&wanted, 0), b"hel").expect("written");
        assert!(matches!(
            inner.transfer(&agent, &host, &task),
            (Outcome::Busy(3), None)
        ));
        // Held, and the file in its place: kept by its holder.
        std::fs::write(&wanted.into, content).expect("kept");
        assert!(matches!(
            inner.transfer(&agent, &host, &task),
            (Outcome::Present, None)
        ));
        // Released: taken, and the file found in its place.
        drop(holder);
        let (outcome, lock) = inner.transfer(&agent, &host, &task);
        assert!(matches!(outcome, Outcome::Present) && lock.is_some());
        // Its cut superseded before it began: nothing asked.
        std::fs::remove_file(&wanted.into).expect("taken away");
        let superseded = Task {
            lock,
            superseded: Arc::new(AtomicBool::new(true)),
            ..task
        };
        assert!(matches!(
            inner.transfer(&agent, &host, &superseded),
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
        let config = crate::client::config(false)
            .max_redirects(REDIRECTS)
            .save_redirect_history(true);
        let agent = atomos_https::agent_trusting_only(config, published.pem())
            .expect("an agent trusting the publisher alone");
        let directory = scratch();
        let wanted = wanted_in(directory.path(), &hosted.url("/up.deb"), &content);
        let lock = Arc::new(files::locked(&wanted).expect("looked").expect("free"));
        let task = task_of(&wanted, Some(Arc::clone(&lock)));
        let inner = Arc::new(Inner::default());
        let host = host_of(&task.url);
        let outcome = inner.ranged(&agent, &host, (&task, &lock));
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
                &agent,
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
}
