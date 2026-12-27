// SPDX-License-Identifier: Apache-2.0

//! A build's waits for its files, as a stage's watchdog reads them
//! (packagefloor): the files each fetcher's threads wait for in
//! [`super::Fetcher::have`], the bytes that come meanwhile -- of the files
//! the build asked for, or from the host of a file waited for -- and the
//! time each wait is credited: all of it but a stretch without a byte past
//! the fetcher's own [`super::Settings::silence`].

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::{Inner, State, Status, host_of};

/// A build's waits for its files, as a stage's watchdog reads them
/// (packagefloor): a wait whose bytes still come is no hang, and one whose
/// bytes stopped ends by the fetcher's word within its
/// [`super::Settings::silence`] -- so a stage's own limit counts its own
/// work, and none of the time it waited.
#[derive(Debug, Clone)]
pub struct Waits {
    pub(super) inner: Arc<Inner>,
    pub(super) asker: u64,
}

impl Waits {
    /// What they have come to now.
    #[must_use]
    pub fn read(&self) -> Waited {
        let now = Instant::now();
        let state = self.inner.lock();
        let Some(waiting) = state.waits.get(&self.asker) else {
            return Waited::default();
        };
        let current = waiting.current.as_ref();
        Waited {
            credited: waiting.credited + current.map_or(Duration::ZERO, |wait| wait.credit(now)),
            current: current.and_then(|wait| {
                let (url, size) = waiting.oldest(&state)?;
                Some(Wait {
                    url,
                    size,
                    lasted: now.saturating_duration_since(wait.since),
                    came: wait.came,
                    quiet: now.saturating_duration_since(wait.heard),
                    silence: wait.silence,
                })
            }),
        }
    }
}

/// What a build's waits for its files have come to ([`Waits::read`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Waited {
    /// The time they are credited, in all, the wait under way's to now
    /// included: each the whole of it but for a stretch past its
    /// [`Wait::silence`] without a byte. Never less than it was while its
    /// fetcher lasts: a stage's clock leaves it out, so that only a silence
    /// past the fetcher's word counts against the stage.
    pub credited: Duration,
    /// The wait under way, where one is: named by the file waited for the
    /// longest that is still fetched.
    pub current: Option<Wait>,
}

/// A wait for the build's files under way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wait {
    /// The address the file waited for the longest is fetched from now.
    pub url: String,
    /// Its size, in bytes.
    pub size: u64,
    /// How long the wait has lasted.
    pub lasted: Duration,
    /// How many bytes came meanwhile: of the files the build asked for, or
    /// from the host of a file it waits for.
    pub came: u64,
    /// How long none has: since the last, or since the wait began.
    pub quiet: Duration,
    /// How long the fetcher goes without a byte of a file and still
    /// fetches it ([`super::Settings::silence`]): the longest of the
    /// files'.
    pub silence: Duration,
}

/// One fetcher's waits for its files ([`super::Fetcher::have`]).
#[derive(Debug, Default)]
pub(super) struct Waiting {
    /// The files its threads wait for now, by their SHA-256: how many
    /// threads wait for each, and since when the first has.
    pub(super) files: BTreeMap<String, (usize, Instant)>,
    /// What its waits that ended are credited ([`Waited::credited`]).
    pub(super) credited: Duration,
    /// The wait under way: from the first of its threads that waits now.
    pub(super) current: Option<Current>,
}

impl Waiting {
    /// The address and size of the file waited for the longest that is
    /// still fetched -- or, where every one has been had, the longest
    /// waited for that is known still.
    fn oldest(&self, state: &State) -> Option<(String, u64)> {
        let (_, entry) = self
            .files
            .iter()
            .filter_map(|(sha256, (_, since))| Some((*since, state.files.get(sha256)?)))
            .min_by_key(|(since, entry)| (!matches!(entry.status, Status::Pending), *since))?;
        Some((
            entry.wanted.sources[entry.source].clone(),
            entry.wanted.size,
        ))
    }
}

/// A wait under way.
#[derive(Debug)]
pub(super) struct Current {
    since: Instant,
    silence: Duration,
    /// The bytes that came for it since it began, and when the last did:
    /// its beginning where none did.
    pub(super) came: u64,
    heard: Instant,
}

impl Current {
    /// What it is credited by `now`: all of it, but for the stretch past
    /// the fetcher's silence without a byte.
    fn credit(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.since)
            .min(self.heard.saturating_duration_since(self.since) + self.silence)
    }
}

impl Inner {
    /// `bytes` came at `now` from `host` -- of the file `sha256`, where
    /// they are one's, here or into another build's partial files: heard
    /// by each wait under way of the fetchers that asked for the file, and
    /// of those that wait for a file of the host's, whose queue moves as
    /// [`super::Error::Stalled`] reads it.
    pub(super) fn heard(
        state: &mut State,
        (host, sha256): (Option<&str>, Option<&str>),
        bytes: u64,
        now: Instant,
    ) {
        let State { files, waits, .. } = state;
        let askers = sha256.and_then(|sha256| files.get(sha256));
        for (asker, waiting) in waits.iter_mut() {
            let asked = askers.is_some_and(|entry| entry.askers.contains_key(asker));
            let of_host = || {
                waiting.files.keys().any(|sha256| {
                    files.get(sha256).is_some_and(|entry| {
                        Some(host_of(&entry.wanted.sources[entry.source]).as_str()) == host
                    })
                })
            };
            if let Some(wait) = waiting.current.as_mut()
                && (asked || of_host())
            {
                wait.came += bytes;
                wait.heard = now;
            }
        }
    }

    /// A thread of fetcher `asker`'s begins to wait for the file `sha256`:
    /// the wait under way, where none was, held as long as the longest
    /// silence of the files it waits for.
    pub(super) fn wait_began(&self, state: &mut State, asker: u64, sha256: &str) {
        let Some(entry) = state.files.get(sha256) else {
            return;
        };
        let now = Instant::now();
        let silence = self.settings.silence(entry.wanted.sources.len());
        let waiting = state.waits.entry(asker).or_default();
        waiting.files.entry(sha256.to_owned()).or_insert((0, now)).0 += 1;
        let current = waiting.current.get_or_insert(Current {
            since: now,
            silence,
            came: 0,
            heard: now,
        });
        current.silence = current.silence.max(silence);
    }

    /// A thread of fetcher `asker`'s waits for the file `sha256` no more:
    /// the wait under way credited, where it was the last.
    pub(super) fn wait_ended(state: &mut State, asker: u64, sha256: &str) {
        let Some(waiting) = state.waits.get_mut(&asker) else {
            return;
        };
        if let Some((threads, _)) = waiting.files.get_mut(sha256) {
            *threads = threads.saturating_sub(1);
            if *threads == 0 {
                waiting.files.remove(sha256);
            }
        }
        if waiting.files.is_empty()
            && let Some(wait) = waiting.current.take()
        {
            waiting.credited += wait.credit(Instant::now());
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::Current;

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// A wait is credited all its time but a silence past the
        /// fetcher's, however its bytes come: what it is not is the
        /// stretch since the last byte past the silence -- and it is never
        /// credited less than it was.
        #[test]
        fn a_wait_is_credited_but_for_a_silence_past_the_fetchers(
            gaps in proptest::collection::vec(0u64..10_000, 0..50),
            tail in 0u64..20_000,
            silence in 1u64..5_000,
        ) {
            let since = Instant::now();
            let millis = Duration::from_millis;
            let mut wait = Current {
                since,
                silence: millis(silence),
                came: 0,
                heard: since,
            };
            let (mut at, mut before) = (since, Duration::ZERO);
            for gap in gaps {
                at += millis(gap);
                let credited = wait.credit(at);
                proptest::prop_assert!(credited >= before);
                // What is not credited: the silence before this byte past
                // the fetcher's.
                let silent = millis(gap).saturating_sub(millis(silence));
                proptest::prop_assert_eq!(credited + silent, at - since);
                before = credited;
                wait.heard = at;
                wait.came += 1;
            }
            let now = at + millis(tail);
            proptest::prop_assert_eq!(
                wait.credit(now) + millis(tail).saturating_sub(millis(silence)),
                now - since
            );
        }
    }
}
