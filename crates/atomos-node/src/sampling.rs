// SPDX-License-Identifier: Apache-2.0

//! `atomos-node ship-metrics`: the machine's metrics read from their
//! providers and shipped to the project's receiver, for as long as the
//! machine runs (roadmap M7.2, Q-366).
//!
//! It starts from what its unit gives it, as `ship-journal` does
//! ([`crate::program::started`]): the settings, which name the providers by
//! their interfaces ([`crate::settings::Settings::sources`]); the
//! certificate the machine shows; its state directory, the buffer's
//! ([`crate::buffer`]).
//!
//! Every [`INTERVAL`] -- twice that while the machine runs on its battery
//! (performance-and-power), one clock for every provider, which answers
//! when it is asked and runs no clock of its own -- it reads every provider
//! at once, each within [`WITHIN`], by `io.systemd.Metrics`
//! ([`atomos_metrics::collecting`], [`crate::sources`]), into one request of
//! OpenTelemetry's metrics, and sends it. A provider that does not answer in
//! its time holds up no other: it is said once, at warning, and the
//! reading's own family ([`crate::sources::answered`]) says it with a 0
//! until it answers again -- never a silent gap. One whose replies are no
//! reading is said once, at error, and none of them is shipped until it
//! answers one again.
//!
//! A receiver that does not take a reading leaves it in the buffer, and
//! every reading after it, until it takes them again, oldest first, after
//! the backoff of [`crate::shipping`] -- said once as it begins and once as
//! it ends. The buffer's bound drops the oldest readings, said once while
//! it lasts and counted when the receiver is back: nothing is lost unsaid.
//!
//! It tells systemd it is ready after its first reading (`READY=1`), and
//! that it is alive at every turn and every half of the watchdog's time
//! (`WATCHDOG=1`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_cryptography::tls::revocation::Checked;
use atomos_error::said;
use atomos_journal::Priority;
use atomos_journal::notify::{Supervisor, Systemd};
use atomos_metrics::collecting::{self, Error as Unread};
use atomos_metrics::wire::Read;
use atomos_varlink::connection::Error as Connection;

use crate::buffer::{self, Buffer};
use crate::otlp::metrics::Request;
use crate::program::{BEAT, Context, Https, Receiver, Started, say, started};
use crate::shipping::{self, Backoff, Outcome};
use crate::sources;

/// How often the providers are read, on mains.
pub const INTERVAL: Duration = Duration::from_secs(60);

/// How long a provider has to answer a reading.
pub const WITHIN: Duration = Duration::from_secs(10);

/// How long the buffer is sent at a stretch before systemd is told again
/// that the shipper is alive: with a reading's time and one request's
/// before it, well within the unit's watchdog of three minutes.
pub const DRAINING: Duration = Duration::from_secs(60);

/// What was last said of a provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Said {
    /// That it was read, and which of its families are not shipped.
    Read(Vec<String>),
    /// That it did not answer, and why.
    Unanswered(String),
    /// That its replies are no reading, and why.
    Refused(String),
}

/// The shipper of the machine's metrics, between readings.
#[derive(Debug)]
pub struct Sampler<R> {
    /// Where requests go.
    pub receiver: R,
    /// The interfaces of the providers read.
    pub sources: Vec<String>,
    /// Where the machine's files are: `/`, or a test's directory.
    pub root: PathBuf,
    /// The readings the receiver has not taken.
    pub buffer: Buffer,
    /// The waits after readings not taken.
    pub backoff: Backoff,
    /// Why the receiver last did not take a reading, while it does not:
    /// said once as it begins, and its end once.
    pub away: Option<String>,
    /// How many readings the bound dropped while the receiver was away.
    pub dropped: u64,
    /// Whether the machine was last found on its battery.
    pub on_battery: bool,
    /// What was last said of each provider.
    pub said: BTreeMap<String, Said>,
    /// How long a provider has to answer: [`WITHIN`], or a test's.
    pub within: Duration,
}

impl<R: Receiver> Sampler<R> {
    /// A sampler of the providers of `sources` under `root`, sending to
    /// `receiver`, keeping what it does not take in `buffer`.
    #[must_use]
    pub fn new(receiver: R, sources: Vec<String>, root: PathBuf, buffer: Buffer) -> Self {
        Self {
            receiver,
            sources,
            root,
            buffer,
            backoff: Backoff::default(),
            away: None,
            dropped: 0,
            on_battery: false,
            said: BTreeMap::new(),
            within: WITHIN,
        }
    }

    /// The interval until the next reading: `interval`, twice that on the
    /// battery -- as the power supplies under the root's `sys` say, by the
    /// power service's one reader of them -- said as it changes.
    pub fn interval(
        &mut self,
        out: &mut dyn atomos_journal::Journal,
        interval: Duration,
    ) -> Duration {
        let listed = atomos_power::supply::listed(&self.root.join("sys"));
        let on_battery = atomos_power::supply::Supply::of(&listed.sources).on_battery();
        if on_battery != self.on_battery {
            self.on_battery = on_battery;
            let said = if on_battery {
                format!(
                    "on the battery: the metrics are read every {} seconds",
                    (interval * 2).as_secs()
                )
            } else {
                format!(
                    "on mains: the metrics are read every {} seconds",
                    interval.as_secs()
                )
            };
            say(out, Priority::Info, said);
        }
        if on_battery { interval * 2 } else { interval }
    }

    /// Every provider read at once, each within its time, in a thread of
    /// its own that the reading does not wait for past that time and a
    /// second: one whose connection is not made -- a socket whose queue is
    /// full, late at the provider's time -- holds up no other, nor the
    /// reading.
    fn collected(&self) -> Vec<(String, Result<Read, Said>)> {
        self.collected_by(collecting::collect)
    }

    /// [`Self::collected`] with each provider read by `reading`: a reading
    /// that has not ended a second past its time is said not to have.
    fn collected_by(
        &self,
        reading: fn(&Path, &str, Duration) -> Result<Read, Unread>,
    ) -> Vec<(String, Result<Read, Said>)> {
        let (sent, received) = std::sync::mpsc::channel();
        for interface in &self.sources {
            let socket = atomos_metrics::socket(interface);
            let socket = self.root.join(socket.strip_prefix("/").unwrap_or(&socket));
            let (theirs, within, sent) = (interface.clone(), self.within, sent.clone());
            std::thread::spawn(move || {
                let read = reading(&socket, &theirs, within);
                let _ = sent.send((theirs, read));
            });
        }
        drop(sent);
        let deadline = Instant::now() + self.within + Duration::from_secs(1);
        let mut read = BTreeMap::new();
        while read.len() < self.sources.len() {
            match received.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok((interface, reading)) => {
                    read.insert(interface, reading);
                }
                Err(_) => break,
            }
        }
        self.sources
            .iter()
            .map(|interface| {
                let reading = match read.remove(interface) {
                    Some(Ok(read)) => Ok(read),
                    // Not there, too late, or gone before it answered.
                    Some(Err(
                        error @ (Unread::Unreached(_)
                        | Unread::Late(_)
                        | Unread::Connection(
                            Connection::Ended | Connection::EndedInMessage | Connection::Socket(_),
                        )),
                    )) => Err(Said::Unanswered(said(&error))),
                    // What it answered is no reading.
                    Some(Err(error)) => Err(Said::Refused(said(&error))),
                    None => Err(Said::Unanswered(format!(
                        "its reading did not end within {:?}",
                        self.within
                    ))),
                };
                (interface.clone(), reading)
            })
            .collect()
    }

    /// What changed of the provider of `interface` said: `saying` now.
    fn changed(
        out: &mut dyn atomos_journal::Journal,
        interface: &str,
        before: Option<Said>,
        saying: &Said,
    ) {
        if before.as_ref() == Some(saying) {
            return;
        }
        match (saying, before) {
            (Said::Read(unshipped), before) => {
                if matches!(before, Some(Said::Unanswered(_) | Said::Refused(_))) {
                    say(
                        out,
                        Priority::Info,
                        format_args!("{interface} answers again"),
                    );
                }
                if !unshipped.is_empty() {
                    say(
                        out,
                        Priority::Info,
                        format_args!(
                            "{interface}'s families {} are of the type object, which no metric \
                             of OpenTelemetry's carries, and are not shipped",
                            unshipped.join(", ")
                        ),
                    );
                }
            }
            (Said::Unanswered(why), _) => say(
                out,
                Priority::Warning,
                format_args!(
                    "{interface} does not answer, and the reading says so until it does: {why}"
                ),
            ),
            (Said::Refused(why), _) => say(
                out,
                Priority::Error,
                format_args!(
                    "{interface}'s replies are no reading atomos reads, and none of them is \
                     shipped: {why}"
                ),
            ),
        }
    }

    /// Every provider read at `now`, nanoseconds since 1970, as one
    /// request, with the node's own family saying which answered; what
    /// changed of each said.
    pub fn reading(&mut self, out: &mut dyn atomos_journal::Journal, now: u64) -> Vec<u8> {
        let mut request = Request::default();
        let mut answered = BTreeMap::new();
        for (interface, read) in self.collected() {
            let saying = match &read {
                Ok(read) => Said::Read(
                    read.unshipped
                        .iter()
                        .map(|name| name.as_str().to_owned())
                        .collect(),
                ),
                Err(said) => said.clone(),
            };
            let before = self.said.insert(interface.clone(), saying.clone());
            Self::changed(out, &interface, before, &saying);
            answered.insert(interface.clone(), read.is_ok());
            if let Ok(read) = read {
                request
                    .resources
                    .push(sources::resource(&interface, &read.families, now));
            }
        }
        request.resources.push(sources::resource(
            sources::NODE,
            &sources::answered(&answered),
            now,
        ));
        request.written()
    }

    /// A reading taken at `now` -- nanoseconds since 1970 -- and delivered:
    /// sent at once where the receiver takes readings and none waits, kept
    /// after those that wait otherwise. The wait before the buffer is sent
    /// again, where the receiver did not take what was sent.
    pub fn sampled(
        &mut self,
        out: &mut dyn atomos_journal::Journal,
        now: u64,
        draw: f64,
    ) -> Option<Duration> {
        let request = self.reading(out, now);
        if self.away.is_some() {
            self.kept(out, &request);
            return None;
        }
        if !self.buffer.is_empty() {
            self.kept(out, &request);
            return self.drained(out, (now / 1_000_000_000, draw), Instant::now() + DRAINING);
        }
        match self.receiver.sent(&request, now / 1_000_000_000) {
            Outcome::Later { after, why } => {
                self.went_away(out, why);
                self.kept(out, &request);
                Some(self.waited(after, draw))
            }
            outcome => {
                self.answered(out, outcome);
                None
            }
        }
    }

    /// What the buffer keeps sent at `now`, seconds since 1970, oldest
    /// first, until it is empty -- the receiver's return said -- or the
    /// receiver does not take one: the wait then; or until `until`, so that
    /// systemd hears the shipper is alive between: no wait then. A reading
    /// kept that cannot be read is taken away, said, so that it holds up
    /// none after it.
    pub fn drained(
        &mut self,
        out: &mut dyn atomos_journal::Journal,
        (now, draw): (u64, f64),
        until: Instant,
    ) -> Option<Duration> {
        loop {
            if Instant::now() >= until {
                return Some(Duration::ZERO);
            }
            let (number, request) = match self.buffer.oldest() {
                Ok(Some(oldest)) => oldest,
                Ok(None) => {
                    self.back(out);
                    return None;
                }
                Err(error) => {
                    say(
                        out,
                        Priority::Error,
                        format_args!(
                            "a reading kept cannot be read, and is taken away unsent: {}",
                            said(&error)
                        ),
                    );
                    if let Err(error) = self.buffer.forgot_oldest() {
                        say(
                            out,
                            Priority::Error,
                            format_args!(
                                "a reading kept that cannot be read cannot be taken away: {}",
                                said(&error)
                            ),
                        );
                        return Some(self.waited(None, draw));
                    }
                    continue;
                }
            };
            match self.receiver.sent(&request, now) {
                Outcome::Later { after, why } => {
                    self.went_away(out, why);
                    return Some(self.waited(after, draw));
                }
                outcome => {
                    self.answered(out, outcome);
                    if let Err(error) = self.buffer.taken(number) {
                        say(
                            out,
                            Priority::Error,
                            format_args!("a reading sent cannot be taken away: {}", said(&error)),
                        );
                        return Some(self.waited(None, draw));
                    }
                }
            }
        }
    }

    /// The wait after a reading not taken: the backoff's, or longer where
    /// the receiver asked for longer.
    fn waited(&mut self, after: Option<Duration>, draw: f64) -> Duration {
        let wait = self.backoff.failed(draw);
        after.map_or(wait, |after| after.max(wait))
    }

    /// What the receiver's answer to a reading it judged says: taken, its
    /// refusals said; malformed, unread or too large, said, and the reading
    /// gone, as asking again cannot change that.
    fn answered(&mut self, out: &mut dyn atomos_journal::Journal, outcome: Outcome) {
        self.backoff.taken();
        match outcome {
            Outcome::Taken { refused: None } | Outcome::Later { .. } => {}
            Outcome::Taken {
                refused: Some((count, why)),
            } => say(
                out,
                Priority::Warning,
                format_args!("the receiver refused {count} data points of a reading: {why}"),
            ),
            Outcome::Malformed { why } => say(
                out,
                Priority::Error,
                format_args!("the receiver called a reading malformed, and it is dropped: {why}"),
            ),
            Outcome::Faulted { why } => say(
                out,
                Priority::Error,
                format_args!(
                    "the receiver did not read a reading's request, a fault of the path and \
                     not of the reading, and it is dropped: {why}"
                ),
            ),
            Outcome::TooLarge => say(
                out,
                Priority::Error,
                "the receiver called a reading too large, and it is dropped",
            ),
        }
    }

    /// `request` kept, what the bound dropped counted and said once.
    fn kept(&mut self, out: &mut dyn atomos_journal::Journal, request: &[u8]) {
        match self.buffer.kept(request) {
            Ok(0) => {}
            Ok(dropped) => {
                if self.dropped == 0 {
                    say(
                        out,
                        Priority::Warning,
                        format_args!(
                            "the metrics kept for the receiver reach their bound of {} MiB, and \
                             the oldest readings are dropped until it takes them",
                            buffer::BOUND >> 20
                        ),
                    );
                }
                self.dropped += dropped;
            }
            Err(error) => say(
                out,
                Priority::Error,
                format_args!("a reading cannot be kept, and is lost: {}", said(&error)),
            ),
        }
    }

    /// The receiver did not take a reading, `why`: said where it took the
    /// last.
    fn went_away(&mut self, out: &mut dyn atomos_journal::Journal, why: String) {
        if self.away.is_none() {
            say(
                out,
                Priority::Warning,
                format_args!(
                    "the receiver does not take the machine's metrics, which are kept until it \
                     does: {why}"
                ),
            );
        }
        self.away = Some(why);
    }

    /// The receiver took every reading kept: said where it had not, with
    /// what the bound dropped meanwhile.
    fn back(&mut self, out: &mut dyn atomos_journal::Journal) {
        if self.away.take().is_some() {
            if self.dropped == 0 {
                say(
                    out,
                    Priority::Info,
                    "the receiver takes the machine's metrics again, every reading kept",
                );
            } else {
                say(
                    out,
                    Priority::Warning,
                    format_args!(
                        "the receiver takes the machine's metrics again; {} readings were \
                         dropped while it did not",
                        self.dropped
                    ),
                );
            }
            self.dropped = 0;
        }
    }
}

/// Nanoseconds since 1970, now.
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_nanos()).unwrap_or(u64::MAX)
        })
}

/// `sampler`'s readings every `interval` -- doubled on the battery -- for
/// ever, or for `readings`, a test's, the last of them followed by the
/// buffer's drain where one is due; the buffer sent again as the backoff
/// says.
pub fn serve<R: Receiver>(
    sampler: &mut Sampler<R>,
    supervisor: &mut dyn Supervisor,
    (out, interval): (&mut dyn atomos_journal::Journal, Duration),
    readings: Option<u64>,
) {
    let beat = supervisor.watchdog().map_or(BEAT, |watchdog| watchdog / 2);
    let mut next = Instant::now();
    let mut again: Option<Instant> = None;
    let mut taken = 0;
    loop {
        if Instant::now() >= next {
            next = Instant::now() + sampler.interval(out, interval);
            if let Some(wait) = sampler.sampled(out, now(), shipping::draw()) {
                again = Some(Instant::now() + wait);
            }
            taken += 1;
            if taken == 1 {
                supervisor.tell("READY=1");
            }
        }
        if again.is_some_and(|at| Instant::now() >= at) {
            again = sampler
                .drained(
                    out,
                    (now() / 1_000_000_000, shipping::draw()),
                    Instant::now() + DRAINING.min(beat),
                )
                .map(|wait| Instant::now() + wait);
        }
        // A test's count ends the loop after the drain due with its last
        // reading: a loop held up past a drain's time takes its next
        // reading first, in the same turn.
        if readings.is_some_and(|readings| taken >= readings) {
            return;
        }
        supervisor.tell("WATCHDOG=1");
        let until = again.map_or(next, |at| at.min(next));
        #[expect(
            clippy::disallowed_methods,
            reason = "sampling: the sampler's clock, cut into the watchdog's beats: the next reading's \
                      time, or the next drain's of the buffer -- each a time chosen, which no \
                      event ends"
        )]
        std::thread::sleep(until.saturating_duration_since(Instant::now()).min(beat));
    }
}

/// The sampler `context` names, under `root`, sending with the client
/// `client` makes of the root and the certificate it shows, handed the
/// receiver's host; or why not, said.
///
/// # Errors
///
/// Where it could not start: [`crate::program::Error`], said to `out` as
/// well; where the settings name no provider, or the buffer cannot be
/// opened, said, and none.
pub fn sampler(
    context: &Context,
    root: &Path,
    out: &mut dyn atomos_journal::Journal,
    client: impl FnOnce(
        (&[u8], bool),
        &atomos_cryptography::tls::Certified,
    ) -> Result<atomos_https::Client, atomos_cryptography::tls::Error>,
) -> Option<Sampler<Https>> {
    let refused = |out: &mut dyn atomos_journal::Journal, error: &dyn std::error::Error| {
        say(out, Priority::Error, said(error));
    };
    let Started {
        settings,
        certified,
        root: authority,
        state,
        ..
    } = started(context)
        .map_err(|error| refused(out, &error))
        .ok()?;
    let url = settings.metrics();
    let client = client((&authority, settings.outside), &certified)
        .map_err(|error| refused(out, &crate::program::Error::Clientless(error)))
        .ok()?
        .reaching(&url);
    if settings.sources.is_empty() {
        say(
            out,
            Priority::Error,
            "the settings name no provider of metrics, whose unit the build writes only where \
             one is",
        );
        return None;
    }
    let buffer = Buffer::open(&state, buffer::BOUND)
        .map_err(|error| {
            say(
                out,
                Priority::Error,
                format_args!(
                    "the readings kept in {} cannot be opened: {}",
                    state.display(),
                    said(&error)
                ),
            );
        })
        .ok()?;
    say(
        out,
        Priority::Info,
        format_args!(
            "shipping the metrics of {} to {}, {} readings kept",
            settings.sources.join(", "),
            settings.to,
            buffer.len()
        ),
    );
    Some(Sampler::new(
        Https {
            client,
            url,
            coding: settings.coding,
        },
        settings.sources,
        root.to_path_buf(),
        buffer,
    ))
}

/// `atomos-node ship-metrics`, as its unit runs it: what it exits with,
/// which is a failure only where it could not start -- once it has, it
/// ships for as long as the machine runs, or for `readings`, a test's. The
/// receiver's chain is judged as `checked` says: the machine's revocation
/// source, made once in the program's `main`.
pub fn ship_metrics(
    context: &Context,
    out: &mut dyn atomos_journal::Journal,
    readings: Option<u64>,
    checked: Checked,
) -> std::process::ExitCode {
    let Some(mut sampler) = sampler(context, Path::new("/"), out, |root, certified| {
        crate::program::client(root, certified, checked)
    }) else {
        return std::process::ExitCode::FAILURE;
    };
    let mut systemd = Systemd::of_the_process();
    serve(&mut sampler, &mut systemd, (out, INTERVAL), readings);
    std::process::ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, VecDeque};
    use std::io::{BufReader, Read as _, Write as _};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use atomos_device_place::laying::{self, ACPI_BATTERY};
    use atomos_journal::notify::Told;
    use atomos_metrics::name::MetricName;
    use atomos_metrics::{Family, Number, Subject};

    use super::{Read, Said, Sampler, Unread, serve};
    use crate::buffer::Buffer;
    use crate::otlp::metrics;
    use crate::program::Receiver;
    use crate::shipping::Outcome;

    /// A moment no draining in a test reaches.
    fn later() -> std::time::Instant {
        std::time::Instant::now() + Duration::from_secs(3600)
    }

    /// A receiver of the test's: it answers each request with the next
    /// outcome set, a take once none is left, and keeps what it was sent
    /// and when; as it takes the first, it puts a directory where the file
    /// `spoiling` names was, where one is named.
    #[derive(Debug, Default)]
    struct Answering {
        outcomes: VecDeque<Outcome>,
        sent: Vec<Vec<u8>>,
        at: Vec<std::time::Instant>,
        spoiling: Option<PathBuf>,
    }

    impl Receiver for Answering {
        fn sent(&mut self, body: &[u8], _now: u64) -> Outcome {
            if let Some(file) = self.spoiling.take() {
                std::fs::remove_file(&file).expect("removed");
                std::fs::create_dir(&file).expect("made");
            }
            self.sent.push(body.to_vec());
            self.at.push(std::time::Instant::now());
            self.outcomes
                .pop_front()
                .unwrap_or(Outcome::Taken { refused: None })
        }
    }

    const BRAKE: &str = "de.ts13.atomos.Brake";
    const FEEDS: &str = "de.ts13.atomos.FeedsSets";

    /// What a provider of the test's answers each connection.
    #[derive(Debug, Clone)]
    enum Answer {
        /// One gauge of the value.
        Value(i64),
        /// Nothing: it holds the connection until the reader ends it.
        Nothing,
        /// Varlink: a family `X` of the type, nothing listed -- of a type
        /// the interface does not define, no reading; of the type object,
        /// one no metric of OpenTelemetry's carries.
        Described(&'static str),
    }

    /// A provider of `interface` under `root`, answering as the answer it
    /// returns is set.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn provider(root: &Path, interface: &'static str, answer: Answer) -> Arc<Mutex<Answer>> {
        let socket = root.join("run/systemd/report").join(interface);
        std::fs::create_dir_all(socket.parent().expect("its directory")).expect("made");
        let listener = UnixListener::bind(&socket).expect("bound");
        let shared = Arc::new(Mutex::new(answer));
        let theirs = Arc::clone(&shared);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let answer = theirs
                    .lock()
                    .map(|answer| answer.clone())
                    .expect("the answer");
                match answer {
                    Answer::Value(value) => {
                        let mut output = stream.try_clone().expect("cloned");
                        let _ = atomos_metrics::serving::serve(
                            &mut BufReader::new(stream),
                            &mut output,
                            "atomos-test",
                            &mut || {
                                Ok(vec![Family::gauge(
                                    MetricName::read(interface, &format!("{interface}.Value"))
                                        .expect("a name"),
                                    "A value",
                                    BTreeMap::from([(Subject::default(), Number::from(value))]),
                                )])
                            },
                        );
                    }
                    Answer::Nothing => {
                        std::thread::spawn(move || {
                            let mut stream = stream;
                            let _ = stream.read_to_end(&mut Vec::new());
                        });
                    }
                    Answer::Described(kind) => {
                        let mut stream = stream;
                        let _ = stream.write_all(
                            format!(
                                "{{\"parameters\":{{\"name\":\"{interface}.X\",\"description\":\"\",\
                                 \"type\":\"{kind}\"}}}}\0{{\"parameters\":{{}},\"error\":\
                                 \"io.systemd.Metrics.NoSuchMetric\"}}\0"
                            )
                            .as_bytes(),
                        );
                        let _ = stream.read_to_end(&mut Vec::new());
                    }
                }
            }
        });
        shared
    }

    /// A machine's root with a buffer, and a sampler of the brake's and
    /// the feeds' providers under it, each given 300 ms.
    fn sampler(root: &Path, bound: u64) -> Sampler<Answering> {
        let state = root.join("state");
        std::fs::create_dir_all(&state).expect("made");
        let mut sampler = Sampler::new(
            Answering::default(),
            vec![BRAKE.to_owned(), FEEDS.to_owned()],
            root.to_path_buf(),
            Buffer::open(&state, bound).expect("opened"),
        );
        sampler.within = Duration::from_millis(300);
        sampler
    }

    /// The providers each sent request names, in order.
    fn named(sent: &[Vec<u8>]) -> Vec<Vec<String>> {
        sent.iter()
            .map(|body| {
                metrics::read(body)
                    .expect("a request")
                    .resources
                    .iter()
                    .map(|resource| format!("{:?}", resource.attributes[0].1))
                    .collect()
            })
            .collect()
    }

    /// The node's own sample of each reading: which providers answered.
    fn answered(body: &[u8]) -> Vec<metrics::Number> {
        let request = metrics::read(body).expect("a request");
        let node = request.resources.last().expect("the node's");
        match &node.metrics[0].data {
            metrics::Data::Gauge(points) => points.iter().map(|point| point.value).collect(),
            other @ (metrics::Data::Sum { .. } | metrics::Data::Histogram(_)) => {
                panic!("a gauge: {other:?}")
            }
        }
    }

    /// State transitions of a provider, as said: not there and not
    /// answering said once each at warning and sampled as 0; answering
    /// again said once; replies that are no reading said once at error and
    /// none of them sent; a provider that holds the connection holds up no
    /// other beyond its time -- and each reading one request.
    #[test]
    fn each_provider_is_read_and_what_changes_is_said_once() {
        let root = atomos_testkit::shallow::directory("node-sampling")
            .expect("a directory of the test's own");
        let mut sampler = sampler(root.path(), 1 << 20);
        let mut out = Vec::new();
        // Nobody there yet: the node's sample alone, each said once.
        assert_eq!(sampler.sampled(&mut out, 1, 0.5), None);
        assert_eq!(sampler.sampled(&mut out, 2, 0.5), None);
        assert_eq!(
            named(&sampler.receiver.sent),
            vec![vec!["String(\"de.ts13.atomos.Node\")".to_owned()]; 2]
        );
        assert_eq!(
            answered(&sampler.receiver.sent[0]),
            [metrics::Number::Int(0), metrics::Number::Int(0)]
        );
        let said = String::from_utf8(std::mem::take(&mut out)).expect("text");
        let lines: Vec<&str> = said.lines().collect();
        assert_eq!(lines.len(), 2, "{said}");
        assert!(
            lines[0].starts_with(
                "<4>atomos-node: de.ts13.atomos.Brake does not answer, and the reading says so until \
                 it does: its socket could not be connected to"
            ),
            "{said}"
        );
        assert!(lines[1].starts_with("<4>atomos-node: de.ts13.atomos.FeedsSets does not answer"));
        let brake = provider(root.path(), BRAKE, Answer::Value(1));
        let _feeds = provider(root.path(), FEEDS, Answer::Value(2));
        assert_eq!(sampler.sampled(&mut out, 3_000_000_000, 0.5), None);
        let request = metrics::read(&sampler.receiver.sent[2]).expect("a request");
        assert_eq!(request.resources.len(), 3);
        assert_eq!(
            request.resources[0].metrics[0].name,
            "de.ts13.atomos.Brake.Value"
        );
        assert_eq!(
            answered(&sampler.receiver.sent[2]),
            [metrics::Number::Int(1), metrics::Number::Int(1)]
        );
        let said = String::from_utf8(std::mem::take(&mut out)).expect("text");
        assert_eq!(
            said,
            "<6>atomos-node: de.ts13.atomos.Brake answers again\n\
             <6>atomos-node: de.ts13.atomos.FeedsSets answers again\n"
        );
        // The brake's replies spoilt: said at error once, none of it sent,
        // the feeds' still.
        *brake.lock().expect("the answer") = Answer::Described("histogram");
        sampler.sampled(&mut out, 4, 0.5);
        sampler.sampled(&mut out, 5, 0.5);
        let said = String::from_utf8(std::mem::take(&mut out)).expect("text");
        assert_eq!(said.lines().count(), 1, "{said}");
        assert!(
            said.starts_with(
                "<3>atomos-node: de.ts13.atomos.Brake's replies are no reading atomos reads, and none \
                 of them is shipped: de.ts13.atomos.Brake.X is of the type \"histogram\", which \
                 io.systemd.Metrics does not define"
            ),
            "{said}"
        );
        assert_eq!(
            named(&sampler.receiver.sent[3..]),
            vec![
                vec![
                    "String(\"de.ts13.atomos.FeedsSets\")".to_owned(),
                    "String(\"de.ts13.atomos.Node\")".to_owned()
                ];
                2
            ]
        );
        // A brake that holds the connection: late, said, and the feeds'
        // read in the same reading, within the brake's time.
        *brake.lock().expect("the answer") = Answer::Nothing;
        let started = std::time::Instant::now();
        sampler.sampled(&mut out, 6, 0.5);
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(
            answered(&sampler.receiver.sent[5]),
            [metrics::Number::Int(0), metrics::Number::Int(1)]
        );
        let said = String::from_utf8(std::mem::take(&mut out)).expect("text");
        assert_eq!(
            said,
            "<4>atomos-node: de.ts13.atomos.Brake does not answer, and the reading says so until it \
             does: it did not answer within 300ms\n"
        );
        *brake.lock().expect("the answer") = Answer::Value(3);
        sampler.sampled(&mut out, 7, 0.5);
        assert_eq!(
            String::from_utf8(out).expect("text"),
            "<6>atomos-node: de.ts13.atomos.Brake answers again\n"
        );
    }

    /// State transitions of the receiver: away, every reading is kept --
    /// said once -- and sent oldest first once it takes them again, said
    /// once; a reading it calls malformed is dropped, said.
    #[test]
    fn readings_wait_while_the_receiver_is_away_and_arrive_in_order() {
        let root = atomos_testkit::shallow::directory("node-sampling")
            .expect("a directory of the test's own");
        let mut sampler = sampler(root.path(), 1 << 20);
        let brake = provider(root.path(), BRAKE, Answer::Value(1));
        let mut out = Vec::new();
        sampler.receiver.outcomes = VecDeque::from([
            Outcome::Later {
                after: Some(Duration::from_secs(30)),
                why: "the receiver answered 503".to_owned(),
            },
            Outcome::Later {
                after: None,
                why: "refused".to_owned(),
            },
        ]);
        // Asked for 30 s: at least that.
        assert_eq!(
            sampler.sampled(&mut out, 1_000_000_000, 1.0),
            Some(Duration::from_secs(30))
        );
        *brake.lock().expect("the answer") = Answer::Value(2);
        assert_eq!(sampler.sampled(&mut out, 2_000_000_000, 1.0), None);
        assert_eq!(sampler.buffer.len(), 2);
        // Still away when asked again: the backoff's doubled wait.
        assert_eq!(
            sampler.drained(&mut out, (3, 1.0), later()),
            Some(Duration::from_secs(2))
        );
        // Back: both, oldest first.
        assert_eq!(sampler.drained(&mut out, (4, 1.0), later()), None);
        assert!(sampler.buffer.is_empty());
        let values: Vec<metrics::Number> = sampler.receiver.sent[2..]
            .iter()
            .map(|body| {
                let request = metrics::read(body).expect("a request");
                match &request.resources[0].metrics[0].data {
                    metrics::Data::Gauge(points) => points[0].value,
                    other @ (metrics::Data::Sum { .. } | metrics::Data::Histogram(_)) => {
                        panic!("a gauge: {other:?}")
                    }
                }
            })
            .collect();
        assert_eq!(values, [metrics::Number::Int(1), metrics::Number::Int(2)]);
        let said = String::from_utf8(std::mem::take(&mut out)).expect("text");
        assert_eq!(
            said,
            "<4>atomos-node: de.ts13.atomos.FeedsSets does not answer, and the reading says so until \
             it does: its socket could not be connected to: the connection's socket failed: No \
             such file or directory (os error 2)\n\
             <4>atomos-node: the receiver does not take the machine's metrics, which are kept \
             until it does: the receiver answered 503\n\
             <6>atomos-node: the receiver takes the machine's metrics again, every reading kept\n"
        );
        // Malformed, unread or too large: dropped, said.
        sampler.receiver.outcomes = VecDeque::from([
            Outcome::Malformed {
                why: "bad".to_owned(),
            },
            Outcome::Faulted {
                why: "unread".to_owned(),
            },
            Outcome::TooLarge,
            Outcome::Taken {
                refused: Some((3, "old".to_owned())),
            },
        ]);
        for at in 5..9 {
            assert_eq!(sampler.sampled(&mut out, at, 0.5), None);
        }
        assert!(sampler.buffer.is_empty());
        let said = String::from_utf8(out).expect("text");
        assert_eq!(
            said,
            "<3>atomos-node: the receiver called a reading malformed, and it is dropped: bad\n\
             <3>atomos-node: the receiver did not read a reading's request, a fault of the path \
             and not of the reading, and it is dropped: unread\n\
             <3>atomos-node: the receiver called a reading too large, and it is dropped\n\
             <4>atomos-node: the receiver refused 3 data points of a reading: old\n"
        );
    }

    /// Boundary of the buffer's bound while the receiver is away: the
    /// oldest readings dropped, said once, and counted when it is back.
    #[test]
    fn what_the_bound_drops_is_said_once_and_counted() {
        let root = atomos_testkit::shallow::directory("node-sampling")
            .expect("a directory of the test's own");
        let _brake = provider(root.path(), BRAKE, Answer::Value(1));
        let size = {
            let mut probe = sampler(root.path(), 1 << 20);
            probe.reading(&mut Vec::new(), 1).len() as u64
        };
        let mut sampler = sampler(root.path(), size * 2);
        sampler.receiver.outcomes = VecDeque::from([Outcome::Later {
            after: None,
            why: "away".to_owned(),
        }]);
        let mut out = Vec::new();
        for _ in 0..5 {
            sampler.sampled(&mut out, 1, 0.5);
        }
        assert_eq!((sampler.buffer.len(), sampler.dropped), (2, 3));
        assert_eq!(sampler.drained(&mut out, (2, 0.5), later()), None);
        let said = String::from_utf8(out).expect("text");
        let lines: Vec<&str> = said.lines().collect();
        assert_eq!(lines.len(), 4, "{said}");
        assert!(lines[2].contains("reach their bound of 64 MiB"), "{said}");
        assert_eq!(
            lines[3],
            "<4>atomos-node: the receiver takes the machine's metrics again; 3 readings were \
             dropped while it did not"
        );
    }

    /// Error guessing: a reading kept whose file went away is said and
    /// taken away, and holds up none after it; and draining stops at its
    /// moment, sending nothing more, for systemd to hear the shipper is
    /// alive before it goes on.
    #[test]
    fn a_reading_kept_that_cannot_be_read_holds_up_none_and_draining_stops_in_time() {
        let root = tempfile::tempdir().expect("a directory");
        let mut sampler = sampler(root.path(), 1 << 20);
        for request in [&b"first"[..], b"second", b"third"] {
            assert_eq!(sampler.buffer.kept(request).expect("kept"), 0);
        }
        let mut out = Vec::new();
        assert_eq!(
            sampler.drained(&mut out, (1, 0.5), std::time::Instant::now()),
            Some(Duration::ZERO)
        );
        assert_eq!(sampler.receiver.sent, Vec::<Vec<u8>>::new());
        std::fs::remove_file(root.path().join("state/00000000000000000000")).expect("removed");
        assert_eq!(sampler.drained(&mut out, (1, 0.5), later()), None);
        assert_eq!(
            sampler.receiver.sent,
            [b"second".to_vec(), b"third".to_vec()]
        );
        assert!(sampler.buffer.is_empty());
        let said = String::from_utf8(out).expect("text");
        assert!(
            said.starts_with(
                "<3>atomos-node: a reading kept cannot be read, and is taken away unsent: "
            ),
            "{said}"
        );
    }

    /// Partition of the power supply (performance-and-power): on mains the
    /// interval, on a battery of the machine's that discharges twice it,
    /// each change said; a battery the firmware does not place in the
    /// machine changes nothing (attack-r70-1).
    #[test]
    fn the_interval_doubles_on_the_battery() {
        let root = tempfile::tempdir().expect("a directory");
        let mut sampler = sampler(root.path(), 1 << 20);
        let mut out = Vec::new();
        let minute = Duration::from_secs(60);
        assert_eq!(sampler.interval(&mut out, minute), minute);
        let sys = root.path().join("sys");
        let plugged = laying::member(
            &sys,
            "power_supply",
            "ds2760-battery.0",
            laying::ONE_WIRE_GAUGE,
        )
        .expect("laid");
        std::fs::write(
            plugged.join("uevent"),
            "POWER_SUPPLY_NAME=ds2760-battery.0\nPOWER_SUPPLY_TYPE=Battery\n\
             POWER_SUPPLY_STATUS=Discharging\nPOWER_SUPPLY_CAPACITY=0\n",
        )
        .expect("written");
        assert_eq!(sampler.interval(&mut out, minute), minute);
        let battery = laying::member(&sys, "power_supply", "BAT0", ACPI_BATTERY).expect("laid");
        std::fs::write(
            battery.join("uevent"),
            "POWER_SUPPLY_NAME=BAT0\nPOWER_SUPPLY_TYPE=Battery\nPOWER_SUPPLY_STATUS=Discharging\n\
             POWER_SUPPLY_PRESENT=1\n",
        )
        .expect("written");
        assert_eq!(sampler.interval(&mut out, minute), minute * 2);
        assert_eq!(sampler.interval(&mut out, minute), minute * 2);
        std::fs::write(
            battery.join("uevent"),
            "POWER_SUPPLY_NAME=BAT0\nPOWER_SUPPLY_TYPE=Battery\nPOWER_SUPPLY_STATUS=Charging\n\
             POWER_SUPPLY_PRESENT=1\n",
        )
        .expect("written");
        assert_eq!(sampler.interval(&mut out, minute), minute);
        assert_eq!(
            String::from_utf8(out).expect("text"),
            "<6>atomos-node: on the battery: the metrics are read every 120 seconds\n\
             <6>atomos-node: on mains: the metrics are read every 60 seconds\n"
        );
    }

    /// The loop: readings at the interval, systemd told it is ready after
    /// the first and alive between them, the buffer sent again after the
    /// wait while the receiver is away. The interval is the backoff's
    /// longest first wait: the third reading comes an interval after the
    /// second began, and so never before the drain the first's refusal set
    /// is due, whatever held the loop up; the loop ends after that drain
    /// (2026-12-29: at 600 ms, a loop the flakes stage's starved row held
    /// past the drain's time took its third reading first and ended there,
    /// all three kept).
    #[test]
    fn the_loop_reads_at_its_interval_and_tells_systemd() {
        let root = atomos_testkit::shallow::directory("node-sampling")
            .expect("a directory of the test's own");
        let _brake = provider(root.path(), BRAKE, Answer::Value(1));
        let mut sampler = sampler(root.path(), 1 << 20);
        sampler.receiver.outcomes = VecDeque::from([Outcome::Later {
            after: None,
            why: "away".to_owned(),
        }]);
        let mut told = Told::default();
        let interval = crate::shipping::FIRST_WAIT;
        let started = std::time::Instant::now();
        serve(
            &mut sampler,
            &mut told,
            (&mut Vec::new(), interval),
            Some(3),
        );
        assert!(started.elapsed() >= interval * 2);
        assert_eq!(told.states().first().map(String::as_str), Some("READY=1"));
        assert!(
            told.states()
                .iter()
                .skip(1)
                .all(|state| state == "WATCHDOG=1")
        );
        // The first not taken, sent again after the backoff's first wait,
        // half a second or more; the readings after it each sent once.
        assert!(sampler.buffer.is_empty(), "{:?}", sampler.buffer);
        assert_eq!(sampler.receiver.sent.len(), 4);
    }

    /// Partition of the types a provider describes: a family of the type
    /// object is read, said once at info and not shipped; its provider's
    /// resource is shipped without it.
    #[test]
    fn a_family_no_metric_carries_is_said_once_and_not_shipped() {
        let root = atomos_testkit::shallow::directory("node-sampling")
            .expect("a directory of the test's own");
        let mut sampler = sampler(root.path(), 1 << 20);
        sampler.sources = vec![BRAKE.to_owned()];
        let _brake = provider(root.path(), BRAKE, Answer::Described("object"));
        let mut out = Vec::new();
        assert_eq!(sampler.sampled(&mut out, 1, 0.5), None);
        assert_eq!(sampler.sampled(&mut out, 2, 0.5), None);
        assert_eq!(
            named(&sampler.receiver.sent),
            vec![
                vec![
                    "String(\"de.ts13.atomos.Brake\")".to_owned(),
                    "String(\"de.ts13.atomos.Node\")".to_owned()
                ];
                2
            ]
        );
        let request = metrics::read(&sampler.receiver.sent[0]).expect("a request");
        assert_eq!(request.resources[0].metrics, Vec::<metrics::Metric>::new());
        assert_eq!(
            answered(&sampler.receiver.sent[0]),
            [metrics::Number::Int(1)]
        );
        assert_eq!(
            String::from_utf8(out).expect("text"),
            "<6>atomos-node: de.ts13.atomos.Brake's families de.ts13.atomos.Brake.X are of the type object, \
             which no metric of OpenTelemetry's carries, and are not shipped\n"
        );
    }

    /// Boundary of the reading's own wait: a provider whose socket's queue
    /// is full is connected to within the reading's time and no longer;
    /// the reading says it does not answer, and reads the others.
    #[test]
    fn a_provider_whose_queue_is_full_holds_up_no_reading() {
        let root = atomos_testkit::shallow::directory("node-sampling")
            .expect("a directory of the test's own");
        let mut sampler = sampler(root.path(), 1 << 20);
        let _feeds = provider(root.path(), FEEDS, Answer::Value(2));
        let socket = root.path().join("run/systemd/report").join(BRAKE);
        let listener = UnixListener::bind(&socket).expect("bound");
        // A queue of one, which one connection never taken fills.
        atomos_syscall::net::listen(&listener, 0).expect("its queue shortened");
        let _queued = UnixStream::connect(&socket).expect("queued");
        let mut out = Vec::new();
        let started = std::time::Instant::now();
        assert_eq!(sampler.sampled(&mut out, 1, 0.5), None);
        let took = started.elapsed();
        assert!(took >= sampler.within, "{took:?}");
        assert!(took < Duration::from_secs(5), "{took:?}");
        assert_eq!(
            answered(&sampler.receiver.sent[0]),
            [metrics::Number::Int(0), metrics::Number::Int(1)]
        );
        assert_eq!(
            String::from_utf8(out).expect("text"),
            "<4>atomos-node: de.ts13.atomos.Brake does not answer, and the reading says so until it \
             does: it did not answer within 300ms\n"
        );
    }

    /// Boundary of the reading's own wait past its readers': a reader that
    /// has not ended a second past its time -- here one held until the
    /// reading is over -- is said not to have, and is not waited for
    /// longer.
    #[test]
    fn a_reader_that_does_not_end_is_waited_for_its_time_and_a_second() {
        static HELD: Mutex<()> = Mutex::new(());
        fn endless(_: &Path, _: &str, within: Duration) -> Result<Read, Unread> {
            drop(HELD.lock());
            Err(Unread::Late(within))
        }
        let root = tempfile::tempdir().expect("a directory");
        let sampler = sampler(root.path(), 1 << 20);
        let held = HELD.lock().expect("held");
        let started = std::time::Instant::now();
        let collected = sampler.collected_by(endless);
        let took = started.elapsed();
        drop(held);
        assert!(took >= sampler.within, "{took:?}");
        let unended = Err(Said::Unanswered(
            "its reading did not end within 300ms".to_owned(),
        ));
        assert_eq!(
            collected,
            [
                (BRAKE.to_owned(), unended.clone()),
                (FEEDS.to_owned(), unended)
            ]
        );
    }

    /// Error guessing on the buffer's files: a reading sent whose file
    /// cannot be taken away, one kept that can neither be read nor taken
    /// away, and one that cannot be kept are each said at error; draining
    /// waits the backoff's wait rather than send a reading twice at once.
    #[test]
    fn a_buffer_whose_files_fail_is_said_and_waited_on() {
        let root = tempfile::tempdir().expect("a directory");
        let mut sampler = sampler(root.path(), 1 << 20);
        let state = root.path().join("state");
        assert_eq!(sampler.buffer.kept(b"first").expect("kept"), 0);
        sampler.receiver.spoiling = Some(state.join("00000000000000000000"));
        let mut out = Vec::new();
        // Sent and taken: a directory where its file was cannot be removed.
        assert_eq!(
            sampler.drained(&mut out, (1, 1.0), later()),
            Some(crate::shipping::FIRST_WAIT)
        );
        // Neither read nor removed: said, and waited on.
        assert_eq!(
            sampler.drained(&mut out, (2, 1.0), later()),
            Some(crate::shipping::FIRST_WAIT * 2)
        );
        assert_eq!(sampler.receiver.sent, [b"first".to_vec()]);
        // Away: the next reading's file is in the way, and it is lost.
        std::fs::create_dir(state.join("00000000000000000001")).expect("made");
        sampler.away = Some("away".to_owned());
        sampler.sources = Vec::new();
        assert_eq!(sampler.sampled(&mut out, 3, 1.0), None);
        assert_eq!(sampler.buffer.len(), 1);
        assert_eq!(
            String::from_utf8(out).expect("text"),
            "<3>atomos-node: a reading sent cannot be taken away: Is a directory (os error 21)\n\
             <3>atomos-node: a reading kept cannot be read, and is taken away unsent: Is a \
             directory (os error 21)\n\
             <3>atomos-node: a reading kept that cannot be read cannot be taken away: Is a \
             directory (os error 21)\n\
             <3>atomos-node: a reading cannot be kept, and is lost: Is a directory (os error 21)\n"
        );
    }

    /// The loop while the receiver stays away: the buffer sent again after
    /// the backoff's wait and not taken, each next wait the backoff's
    /// doubled; every reading kept, the oldest alone sent each time. The
    /// interval is the backoff's longest first wait, so that the loop has
    /// drained once by its third reading, whatever held it up (the loop
    /// above); how many drains came after is the clock's.
    #[test]
    fn the_loop_keeps_every_reading_while_the_receiver_stays_away() {
        let root = atomos_testkit::shallow::directory("node-sampling")
            .expect("a directory of the test's own");
        let _brake = provider(root.path(), BRAKE, Answer::Value(1));
        let mut sampler = sampler(root.path(), 1 << 20);
        // Away for good: more refusals than the loop asks for in a quarter
        // of an hour, each wait at least half the backoff's next.
        sampler.receiver.outcomes = VecDeque::from(vec![
            Outcome::Later {
                after: None,
                why: "away".to_owned(),
            };
            16
        ]);
        serve(
            &mut sampler,
            &mut Told::default(),
            (&mut Vec::new(), crate::shipping::FIRST_WAIT),
            Some(3),
        );
        // The first reading sent, and sent again at each drain, never a
        // reading after it: a drain ends at the first not taken.
        let sent = &sampler.receiver.sent;
        assert!(sent.len() >= 2, "sent {} times", sent.len());
        assert!(sent.iter().all(|body| *body == sent[0]));
        assert_eq!(sampler.buffer.len(), 3);
        // Each refusal doubled the next wait, up to its longest, and the
        // loop waited it out: the k-th send came at least half the k-th
        // wait after the one before (the backoff draws each wait from a
        // half of it to the whole), a least time on the clock, which no
        // load shortens.
        let mut backoff = crate::shipping::Backoff::default();
        for _ in sent {
            let _ = backoff.failed(0.0);
        }
        assert_eq!(sampler.backoff, backoff);
        let mut wait = crate::shipping::FIRST_WAIT;
        let at = &sampler.receiver.at;
        for (before, after) in at.iter().zip(at.iter().skip(1)) {
            let gap = after.duration_since(*before);
            assert!(gap >= wait / 2, "{gap:?} after a wait of {wait:?}");
            wait = (wait * 2).min(crate::shipping::LONGEST_WAIT);
        }
    }
}
