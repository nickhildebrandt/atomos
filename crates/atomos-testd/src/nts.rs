// SPDX-License-Identifier: Apache-2.0

//! A clock of the machine's asked over NTS as a device on its network asks
//! it (RFC 8915): one key exchange with the name the machine is asked by
//! there, its certificate verified against the roots given and nothing
//! else, and one time request with a cookie that exchange handed -- composed
//! from atomos-ntp's records and packets and atomos-cryptography's
//! [`NtsClient`], never the time service's synchroniser, so that the server
//! is judged by a client of the test's own. Run by the prober inside the
//! namespace of the network it asks from, as `ask-nts <address> <name>
//! <port> <roots>`, it says on one line what the answer said ([`Heard::written`]),
//! which the prober judges against its true clock ([`judged`]) -- or how it
//! got no answer a client takes ([`Failing::written`]), which the prober
//! fails the claim by.

use std::cell::Cell;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::path::Path;
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_cryptography::nts::Key;
use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_cryptography::tls::{Dates, NtsClient, Uninterrupted};
use atomos_error::said;
use atomos_ntp::key_exchange::{self, Direction};
use atomos_ntp::packet::{self, LeapIndicator, Packet};
use atomos_ntp::time::{PollInterval, SignedDuration, Timestamp};
use atomos_syscall::time::{ClockId, Timespec, clock_gettime};

use crate::answer::{Answer, Failing, Outcome};

/// How long the key exchange may take, and the time request: a server that
/// answers does in milliseconds.
const WITHIN: Duration = Duration::from_secs(10);

/// The poll interval the request says: 2^4 s, a client's first (RFC 5905
/// section 7.3); the server echoes it and makes nothing of it.
const POLL: i8 = 4;

/// What the server's answer said, in nanoseconds where it is a time: the
/// leap indicator's two bits, the stratum, the clock's offset from the
/// asker's (RFC 5905 section 8: `((T2 - T1) + (T3 - T4)) / 2`), the round
/// trip less the server's own time (`(T4 - T1) - (T3 - T2)`), and the root
/// delay and dispersion it says of its clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Heard {
    pub(crate) leap: u8,
    pub(crate) stratum: u8,
    pub(crate) offset: i64,
    pub(crate) delay: i64,
    pub(crate) root_delay: i64,
    pub(crate) root_dispersion: i64,
}

impl Heard {
    /// The line it is said in: `leap <bits> stratum <n> offset <ns> delay
    /// <ns> root-delay <ns> root-dispersion <ns>`.
    pub(crate) fn written(&self) -> String {
        format!(
            "leap {} stratum {} offset {} delay {} root-delay {} root-dispersion {}",
            self.leap, self.stratum, self.offset, self.delay, self.root_delay, self.root_dispersion
        )
    }

    /// The line `line` is, read back: none where it is no such line.
    pub(crate) fn read(line: &str) -> Option<Self> {
        let words: Vec<&str> = line.split_whitespace().collect();
        let [
            "leap",
            leap,
            "stratum",
            stratum,
            "offset",
            offset,
            "delay",
            delay,
            "root-delay",
            root_delay,
            "root-dispersion",
            root_dispersion,
        ] = words[..]
        else {
            return None;
        };
        Some(Self {
            leap: leap.parse().ok()?,
            stratum: stratum.parse().ok()?,
            offset: offset.parse().ok()?,
            delay: delay.parse().ok()?,
            root_delay: root_delay.parse().ok()?,
            root_dispersion: root_dispersion.parse().ok()?,
        })
    }
}

/// `ask-nts ADDRESS NAME PORT ROOTS`: the clock at `address` asked over NTS
/// for `name`, its keys agreed on `port`, trusting the roots in the file
/// `roots` alone, and what it answered said ([`Heard::written`]) -- or how
/// and why it answered nothing a client takes ([`Failing::written`]), which
/// is an asking to its end too. The roots are the world's own, which no
/// revocation list names: nothing is judged by one
/// ([`Unchecked::TestAuthority`]).
///
/// # Errors
///
/// The clock could not be asked: why.
#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn ask(address: Ipv4Addr, name: &str, port: u16, roots: &Path) -> Result<(), String> {
    let asked = asking((address, name, port, roots), key_exchange::NTP_PORT)?;
    println!(
        "{}",
        asked.as_ref().map_or_else(Failing::written, Heard::written)
    );
    Ok(())
}

/// How long a port's ceiling of connections from one address takes at the
/// most to give one back once it is spent: one at 30 a minute, as tight as
/// the clock's key exchanges (the firewall's `served.nts.<network>`) have
/// ever been held, and tighter than any other port a server of the
/// machine's is audited on.
pub(crate) const REFILLED: Duration = Duration::from_secs(2);

/// A wait of [`REFILLED`]: what an audit of a server waits before it makes
/// an offer again that the port's ceiling may have reset.
pub(crate) fn refilled() {
    #[expect(
        clippy::disallowed_methods,
        reason = "the subject is a while: a ceiling of connections from one address gives one back \
                  only as time passes, and no event says it"
    )]
    std::thread::sleep(REFILLED);
}

/// [`ask`]'s asking, the time asked on `ntp` where the exchange names no
/// port of its own: what the clock answered, or how it did not -- or why it
/// could not be asked.
fn asking(
    (address, name, port, roots): (Ipv4Addr, &str, u16, &Path),
    ntp: u16,
) -> Result<Result<Heard, Failing>, String> {
    let roots =
        std::fs::read(roots).map_err(|error| format!("{}: {}", roots.display(), said(&error)))?;
    let client = NtsClient::trusting_only(
        &roots,
        atomos_cryptography::tls::revocation::Authority::Project,
        Checked::Not(Unchecked::TestAuthority),
    )
    .map_err(|error| said(&error))?;
    Ok(asked(&client, IpAddr::V4(address), name, (port, ntp)))
}

/// The wall clock now, as NTP counts it: the asker's T1 and T4. Where the
/// world keeps the machine's clock (decision 0132) the world's clock is set
/// first -- what a span is counted by there sets it -- and elsewhere that
/// reading is the prober's monotonic clock, which sets nothing.
fn now() -> Timestamp {
    let _ = crate::probe::clock::counting(std::path::Path::new(crate::probe::clock::PORT))();
    clock_gettime(ClockId::Realtime).map_or_else(|_| Timestamp::default(), timestamp)
}

/// The wall clock's `time` as NTP counts it.
fn timestamp(time: Timespec) -> Timestamp {
    Timestamp::from_unix(time.tv_sec, u32::try_from(time.tv_nsec).unwrap_or(0))
}

/// Why a step of the asking failed, said as [`said`] says an error.
type Failure = Box<dyn std::error::Error>;

/// The clock at `address` asked over NTS by `client` for `name`, its key
/// exchange on the first of `ports`, the time on the port the exchange
/// names or else the second: what it answered.
///
/// # Errors
///
/// How and why it answered nothing a client takes, at the step that
/// failed: no answer where a step was waited out, a refusal where the
/// server turned it away -- its connection refused or reset, its request
/// answered with NTS's negative acknowledgement -- and another answer
/// where it answered what a client does not take.
pub(crate) fn asked(
    client: &NtsClient,
    address: IpAddr,
    name: &str,
    (port, ntp): (u16, u16),
) -> Result<Heard, Failing> {
    let at = SocketAddr::new(address, port);
    let stream = TcpStream::connect_timeout(&at, WITHIN).map_err(|error| {
        Failing::of(
            Some(error.kind()),
            format!("no connection to {at}: {}", said(&error)),
        )
    })?;
    let mut bounded = Uninterrupted::new(stream, WITHIN);
    bounded.set_deadline(Some(Instant::now() + WITHIN));
    let (response, keys) = agreed(client, name, at, bounded)?;
    let server = match &response.server {
        None => address,
        Some(named) => named.parse().map_err(|_| {
            Failing::of(
                None,
                format!("the key exchange at {at} named the server {named:?}"),
            )
        })?,
    };
    let server = SocketAddr::new(server, response.port.unwrap_or(ntp));
    // An answer with no cookie is none `read` takes.
    let cookie = response.cookies.first().cloned().unwrap_or_default();
    timed(server, cookie, &keys)
        .map_err(|failing| failing.after(&format!("the time request to {server}")))
}

/// The key exchange with the server at `at` over `stream`, as
/// [`exchanged`] makes it -- or how and why it failed: as the stream
/// failed where it did, a wait run out or a connection reset, which the
/// handshake says only in OpenSSL's words; another answer where the server
/// answered what a client does not take.
fn agreed<S: Read + Write>(
    client: &NtsClient,
    name: &str,
    at: SocketAddr,
    stream: S,
) -> Result<(key_exchange::Response, (Key, Key)), Failing> {
    let failed = Rc::new(Cell::new(None));
    let witnessed = Witnessed {
        stream,
        failed: Rc::clone(&failed),
    };
    exchanged(client, name, witnessed).map_err(|error| {
        Failing::of(
            failed.get(),
            format!("the key exchange at {at}: {}", said(&*error)),
        )
    })
}

/// A stream that keeps the kind of the last error a read or a write on it
/// failed with, in `failed`: what a TLS handshake over it says only in
/// OpenSSL's words, so that a key exchange waited out, or reset, is told
/// apart from one answered otherwise.
struct Witnessed<S> {
    stream: S,
    failed: Rc<Cell<Option<std::io::ErrorKind>>>,
}

impl<S> Witnessed<S> {
    /// What a step of the stream came to, how it failed kept where it did.
    fn witnessed<T>(&self, done: Result<T, std::io::Error>) -> Result<T, std::io::Error> {
        if let Err(error) = &done {
            self.failed.set(Some(error.kind()));
        }
        done
    }
}

impl<S: Read> Read for Witnessed<S> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let done = self.stream.read(buffer);
        self.witnessed(done)
    }
}

impl<S: Write> Write for Witnessed<S> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let done = self.stream.write(bytes);
        self.witnessed(done)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let done = self.stream.flush();
        self.witnessed(done)
    }
}

/// The key exchange over `stream`, its server's certificate verified by
/// `client` for `name`: what the server answered, and the keys to seal a
/// request with and to open its answer with.
fn exchanged<S: Read + Write>(
    client: &NtsClient,
    name: &str,
    stream: S,
) -> Result<(key_exchange::Response, (Key, Key)), Failure> {
    let (mut tls, _) = client.connect(
        name,
        stream,
        Dates {
            floor: 0,
            unsynchronised: false,
        },
    )?;
    tls.write_all(&key_exchange::request()?)?;
    tls.flush()?;
    let mut answer = Vec::new();
    let mut chunk = [0_u8; 1024];
    while key_exchange::complete(&answer)?.is_none() {
        match tls.read(&mut chunk)? {
            0 => return Err("closed before its answer ended".into()),
            read => answer.extend_from_slice(&chunk[..read]),
        }
    }
    let response = key_exchange::read(&answer)?;
    let key = |direction| -> Result<Key, Failure> {
        let algorithm = response.algorithm;
        let context = key_exchange::context(algorithm, direction);
        let drawn = tls.exported(
            key_exchange::EXPORTER_LABEL,
            &context,
            algorithm.key_length(),
        )?;
        Ok(Key::new(algorithm, drawn)?)
    };
    let keys = (
        key(Direction::ClientToServer)?,
        key(Direction::ServerToClient)?,
    );
    tls.close();
    Ok((response, keys))
}

/// Another answer, `error` what was met: a request that could not be
/// made, or an answer a client does not take.
fn otherwise(error: impl std::error::Error + 'static) -> Failing {
    Failing::of(None, said(&error))
}

/// One time request to `server` over NTS, with `cookie`, sealed with the
/// first of `keys` and its answer opened with the second: what it said.
///
/// # Errors
///
/// Why there is no answer a client takes, and how: none in time, which is
/// no answer; NTS's negative acknowledgement, or the request turned away,
/// a refusal; one whose authenticator does not open, or one to another
/// request, another answer.
fn timed(
    server: SocketAddr,
    cookie: Vec<u8>,
    (sealing, opening): &(Key, Key),
) -> Result<Heard, Failing> {
    let failed = |error: std::io::Error| Failing::of(Some(error.kind()), said(&error));
    let (request, identifier) =
        Packet::nts_request(cookie, 0, PollInterval::from_exponent(POLL)).map_err(otherwise)?;
    let bytes = request.write(Some(sealing)).map_err(otherwise)?;
    let unspecified = match server {
        SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    let socket = UdpSocket::bind((unspecified, 0)).map_err(failed)?;
    socket.connect(server).map_err(failed)?;
    let mut waiting = Uninterrupted::new(&socket, WITHIN);
    waiting.set_deadline(Some(Instant::now() + WITHIN));
    let sent = now();
    socket.send(&bytes).map_err(failed)?;
    let mut buffer = [0_u8; 1500];
    let length = waiting
        .received(|socket| socket.recv(&mut buffer))
        .map_err(|error| failed(error).after("no answer"))?;
    let received = now();
    // An answer is taken only where its authenticator opened; one that
    // carries none is read, unopened, only for NTS's negative
    // acknowledgement (RFC 8915 section 5.7), as the time service's source
    // reads it.
    let answer = match packet::read(&buffer[..length], opening) {
        Ok(answer) => answer,
        Err(packet::Error::Unsealed)
            if packet::read_unopened(&buffer[..length])
                .is_ok_and(|unopened| unopened.is_kiss_ntsn() && unopened.answers(&identifier)) =>
        {
            return Err(Failing {
                outcome: Outcome::Refused,
                why: "answered with NTS's negative acknowledgement".to_owned(),
            });
        }
        Err(error) => return Err(otherwise(error).after("no answer it takes")),
    };
    if !answer.answers(&identifier) {
        return Err(Failing::of(
            None,
            "the answer carries another request's identifier or origin".to_owned(),
        ));
    }
    let (asked, answered) = (
        answer.receive_timestamp() - sent,
        answer.transmit_timestamp() - received,
    );
    let round = (received - sent) - (answer.transmit_timestamp() - answer.receive_timestamp());
    Ok(Heard {
        leap: leap_bits(answer.leap()),
        stratum: answer.stratum(),
        offset: nanoseconds(asked + answered) / 2,
        delay: nanoseconds(round),
        root_delay: nanoseconds(answer.root_delay()),
        root_dispersion: nanoseconds(answer.root_dispersion()),
    })
}

/// The two bits the wire carries `leap` as (RFC 5905 section 7.3).
const fn leap_bits(leap: LeapIndicator) -> u8 {
    match leap {
        LeapIndicator::NoWarning => 0,
        LeapIndicator::Leap61 => 1,
        LeapIndicator::Leap59 => 2,
        LeapIndicator::Unknown | LeapIndicator::Unsynchronised => 3,
    }
}

/// `duration` in whole nanoseconds.
fn nanoseconds(duration: SignedDuration) -> i64 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "an NTP duration's seconds, within 2^31, are far within an i64 of nanoseconds"
    )]
    let whole = (duration.to_seconds() * 1e9).round() as i64;
    whole
}

/// The root distance past which a client takes no clock -- half its root
/// delay and its root dispersion -- in nanoseconds: RFC 5905's MAXDIST,
/// 1 s (section 7.2), past which `atomos-time serve` answers with the alarm.
const MAXDIST: i64 = 1_000_000_000;

/// The root distance a server at stratum 1 -- a machine on its
/// hypervisor's clock, read to microseconds -- holds to, in nanoseconds:
/// 100 ms. Past it, the clock was marked synchronised with an offset still
/// to slew, which the step that first sets the clock leaves none of
/// (decision 0207, amended 2026-12-24).
const REFERENCED: i64 = 100_000_000;

/// What a clock that answered `heard` holds to, kept by its answer: not the
/// alarm (LI 3, RFC 5905 section 7.3); a stratum a client takes, 1 to 15
/// (section 7.3: 1 a server synchronised to a reference clock, as a
/// machine's on the hypervisor's clock answers, 0 unspecified or a kiss, 16
/// unsynchronised); a root distance -- the error it says of itself, its root
/// dispersion and half its root delay -- within [`MAXDIST`], so that no
/// server buys a pass by declaring a large one -- within [`REFERENCED`] at
/// stratum 1, a machine on its hypervisor's clock; and its time within that
/// distance, half the round trip, which the asker cannot place, and `kept`,
/// how far the asker's own clock may be from the true one.
pub(crate) fn judged(heard: &Heard, kept: i64, asked: &str) -> Answer {
    if heard.leap == 3 {
        return Answer::Failed(format!(
            "{asked} answers with the alarm, LI 3: a clock no client takes"
        ));
    }
    if !(1..=15).contains(&heard.stratum) {
        return Answer::Failed(format!(
            "{asked} answers at stratum {}, which no client takes",
            heard.stratum
        ));
    }
    let distance = heard.root_dispersion + heard.root_delay / 2;
    if distance > MAXDIST {
        return Answer::Failed(format!(
            "{asked} says its root distance is {distance} ns, past the {MAXDIST} ns beyond \
             which a client takes no clock (RFC 5905, MAXDIST)"
        ));
    }
    if heard.stratum == 1 && distance > REFERENCED {
        return Answer::Failed(format!(
            "{asked} says its root distance is {distance} ns at stratum 1, past the {REFERENCED} \
             ns a machine on its hypervisor's clock is kept within"
        ));
    }
    let bound = distance + heard.delay.max(0) / 2 + kept;
    let said = format!(
        "{asked}: LI {}, stratum {}, offset {} ns, within {bound} ns: a root dispersion of {} \
         ns, half a root delay of {} ns, half a round trip of {} ns, and {kept} ns the prober's \
         own clock is kept to",
        heard.leap,
        heard.stratum,
        heard.offset,
        heard.root_dispersion,
        heard.root_delay,
        heard.delay
    );
    if heard.offset.abs() <= bound {
        Answer::Measured(said)
    } else {
        Answer::Failed(format!("the offset is past its bound -- {said}"))
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::{IpAddr, Ipv4Addr, TcpListener, UdpSocket};
    use std::path::Path;
    use std::sync::{Arc, RwLock};
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    use atomos_cryptography::nts::Key;
    use atomos_cryptography::tls::revocation::{Checked, Unchecked};
    use atomos_cryptography::tls::{NtsClient, NtsServer};
    use atomos_ntp::identifiers::ReferenceId;
    use atomos_ntp::key_exchange::{self, Direction};
    use atomos_ntp::packet::{self, Answer, LeapIndicator, Packet};
    use atomos_ntp::server::key_exchange::{self as served, Request};
    use atomos_ntp::time::{PollInterval, SignedDuration, Timestamp};
    use atomos_testkit::timeout::Timeout;
    use atomos_time::serve::{Journal, Sockets};
    use atomos_time_interface::client::Client;
    use atomos_time_interface::server::Product;
    use atomos_time_interface::serving::Serving;
    use atomos_time_interface::{LeapSecond, Standing, Synchronisation};

    use super::{Heard, asked, asking, judged, leap_bits};
    use crate::answer::{Answer as Answered, Failing, Outcome};
    use crate::probe::clock::bound;

    /// A name the tests' servers are certified for.
    const NAME: &str = "time.test";

    /// The time now, in nanoseconds since 1970.
    fn nanoseconds() -> i64 {
        i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("after 1970")
                .as_nanos(),
        )
        .expect("before 2262")
    }

    /// A router's synchronisation: synchronised at stratum 2, a
    /// millisecond's root delay and two of dispersion, updated now.
    fn a_router_s() -> Synchronisation {
        Synchronisation {
            standing: Standing::Synchronised,
            stratum: 2,
            reference: u32::from_be_bytes([192, 0, 2, 1]),
            root_delay: Some(1_000_000),
            root_dispersion: Some(2_000_000),
            updated: Some(nanoseconds()),
            leap: LeapSecond::None,
            ..Synchronisation::default()
        }
    }

    /// The time service's interface served at `interface` by the
    /// interface's one server, as this daemon serves the world's clock,
    /// `said` published on it -- and held by the server once a call of the
    /// test's own is answered with it.
    fn the_time_service_says(interface: &Path, said: &Synchronisation) -> Serving {
        let serving = Serving::started(
            bound(interface).expect("bound"),
            Product {
                name: "a test",
                version: "0",
            },
            Synchronisation::default(),
            Box::new(drop),
        )
        .expect("served");
        serving.publish(said.clone());
        let held = Client::connect(interface)
            .and_then(|mut client| client.status(Timeout::Answer.duration()))
            .expect("answered");
        assert_eq!(&held, said);
        serving
    }

    /// What the server at `ports` answers, asked again until `wanted`
    /// holds of it, within [`Timeout::Answer`]: `atomos-time serve` takes
    /// each synchronisation it is told on a thread of its own, and nothing
    /// it says tells the test when it took one in. The last answer, where
    /// none held.
    fn heard_once(client: &NtsClient, ports: (u16, u16), wanted: impl Fn(&Heard) -> bool) -> Heard {
        let deadline = Instant::now() + Timeout::Answer.duration();
        loop {
            let heard =
                asked(client, IpAddr::V4(Ipv4Addr::LOCALHOST), NAME, ports).expect("answered");
            if wanted(&heard) || Instant::now() >= deadline {
                return heard;
            }
        }
    }

    /// `atomos-time serve` itself on the loopback, serving the time the
    /// time service's interface at `interface` says, certified for
    /// [`NAME`]: its key exchange's port and its time's, and its
    /// certificate.
    fn served_by_atomos_time(interface: &Path) -> ((u16, u16), String) {
        let (certificate, key) = NtsServer::self_certified(NAME).expect("credentials");
        let server = NtsServer::presenting(certificate.as_bytes(), key.expose_secret().as_bytes())
            .expect("a server");
        let stream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bound");
        let datagram = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bound");
        let ports = (
            stream.local_addr().expect("its port").port(),
            datagram.local_addr().expect("its port").port(),
        );
        let keys = Arc::new(RwLock::new(
            atomos_ntp::server::cookie::KeySet::new(
                Instant::now(),
                atomos_ntp::server::cookie::ROTATED_EVERY,
            )
            .expect("keys"),
        ));
        let interface = interface.to_path_buf();
        std::thread::spawn(move || {
            atomos_time::serve::serve(
                Sockets {
                    datagrams: vec![datagram],
                    streams: vec![stream],
                },
                Some(server),
                &keys,
                &interface,
                &Arc::new(Journal::new(Box::new(std::io::sink()))),
            )
        });
        (ports, certificate)
    }

    #[test]
    fn a_clock_is_asked_over_nts_and_judged_by_what_it_answers() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let interface = directory.path().join("de.ts13.atomos.Time");
        let serving = the_time_service_says(&interface, &a_router_s());
        let (ports, certificate) = served_by_atomos_time(&interface);
        let client = NtsClient::trusting_only(
            certificate.as_bytes(),
            atomos_cryptography::tls::revocation::Authority::Project,
            Checked::Not(Unchecked::TestAuthority),
        )
        .expect("a client");
        let localhost = IpAddr::V4(Ipv4Addr::LOCALHOST);
        // Keys agreed for the name, the request authenticated, its answer
        // opened: a router's clock, which is this machine's.
        let heard = heard_once(&client, ports, |heard| heard.stratum == 2);
        assert_eq!((heard.leap, heard.stratum), (0, 2), "{heard:?}");
        // The wire's root delay and dispersion are counted in 2^-16 s, some
        // 15 microseconds, and cut down to it.
        assert!(
            (984_000..=1_000_000).contains(&heard.root_delay),
            "{heard:?}"
        );
        assert!(
            (1_984_000..2_100_000).contains(&heard.root_dispersion),
            "the dispersion said grown by 15 ppm since: {heard:?}"
        );
        assert!((0..1_000_000_000).contains(&heard.delay), "{heard:?}");
        // One clock asked of itself: its offset nought, measured within
        // half the round trip, which the asker cannot place (RFC 5905
        // section 8), and a microsecond of the timestamps' rounding.
        assert!(heard.offset.abs() <= heard.delay / 2 + 1_000, "{heard:?}");
        assert!(matches!(
            judged(&heard, 10_000_000, "the clock"),
            Answered::Measured(said) if said.starts_with("the clock: LI 0, stratum 2, offset ")
        ));
        // The same from the command, which says it on one line.
        let roots = directory.path().join("roots.pem");
        std::fs::write(&roots, &certificate).expect("written");
        let arguments = (Ipv4Addr::LOCALHOST, NAME, ports.0, roots.as_path());
        assert!(matches!(
            asking(arguments, ports.1),
            Ok(Ok(heard)) if heard.stratum == 2
        ));
        // Trusting another's certificate alone: no key exchange, which the
        // server answered with a certificate a client does not take.
        let (another, _) = NtsServer::self_certified(NAME).expect("another's");
        std::fs::write(&roots, &another).expect("written");
        assert!(matches!(
            asking(arguments, ports.1),
            Ok(Err(Failing { outcome: Outcome::Otherwise, why }))
                if why.starts_with("the key exchange at 127.0.0.1:")
        ));
        // The clock no longer synchronised -- as when the time service's
        // breaker stops it -- told the server: answered with the alarm,
        // which no client takes.
        let unset = Synchronisation {
            standing: Standing::Unset,
            ..a_router_s()
        };
        serving.publish(unset);
        let unsynchronised = leap_bits(LeapIndicator::Unsynchronised);
        let alarm = heard_once(&client, ports, |heard| heard.leap == unsynchronised);
        assert_eq!(leap_bits(LeapIndicator::Unsynchronised), alarm.leap);
        assert_eq!(
            judged(&alarm, 0, "the clock"),
            Answered::Failed(
                "the clock answers with the alarm, LI 3: a clock no client takes".to_owned()
            )
        );
        // Nobody at a port: turned away, a refusal.
        let (_held, refusing) = atomos_testkit::listening::refusing();
        assert!(matches!(
            asked(&client, localhost, NAME, (refusing.port(), 1)),
            Err(Failing { outcome: Outcome::Refused, why }) if why.starts_with("no connection to ")
        ));
        // The command says so on its one line, and has asked to its end.
        assert_eq!(
            super::ask(Ipv4Addr::LOCALHOST, NAME, refusing.port(), &roots),
            Ok(())
        );
    }

    /// Verifies: REQ-ARG-17. Technique: error guessing -- roots that are not
    /// there. Oracle: specification (the file named and why).
    #[test]
    fn the_command_reads_its_roots_and_fails_where_they_are_none() {
        let localhost = Ipv4Addr::LOCALHOST;
        assert!(
            asking(
                (localhost, NAME, 4460, Path::new("/nonexistent/roots.pem")),
                1
            )
            .is_err_and(|why| why.starts_with("/nonexistent/roots.pem: "))
        );
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let roots = directory.path().join("roots.pem");
        std::fs::write(&roots, "no roots").expect("written");
        assert!(asking((localhost, NAME, 4460, &roots), 1).is_err());
        assert!(super::ask(localhost, NAME, 4460, &roots).is_err());
    }

    /// How a test's own server of NTS goes wrong, or does not.
    #[derive(Clone, Copy)]
    enum Wrong {
        /// It answers as a server does.
        Not,
        /// It closes its key exchange before the answer ends.
        Closing,
        /// It names another server to ask, by name.
        Naming,
        /// It names another server to ask, by an IPv6 address.
        NamingSix,
        /// It hands no cookie.
        Cookieless,
        /// It seals its answer with the client's key.
        Unsealed,
        /// It answers another request than the one asked.
        Another,
        /// It answers with NTS's negative acknowledgement.
        Refusing,
        /// It is gone once it agreed the keys: the port its time is asked
        /// on refuses.
        Gone,
    }

    /// The socket a test's own server answers the time on, where it does --
    /// and where it is [`Wrong::Gone`], none, and the socket that holds its
    /// port refusing instead -- and that port.
    fn time_s_socket(wrong: Wrong) -> (Option<UdpSocket>, Option<UdpSocket>, u16) {
        if let Wrong::Gone = wrong {
            let (held, at) = atomos_testkit::listening::refusing_datagrams();
            return (None, Some(held), at.port());
        }
        let datagram = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bound");
        let port = datagram.local_addr().expect("its port").port();
        (Some(datagram), None, port)
    }

    /// `answer`, a key exchange's, naming another server to ask where
    /// `wrong` says so: a Server Negotiation record (type 6) before its End
    /// of Message.
    fn named(answer: &mut Vec<u8>, wrong: Wrong) {
        let named: &[u8] = match wrong {
            Wrong::Naming => b"ntp.example",
            Wrong::NamingSix => b"::1",
            _ => return,
        };
        let end = answer.split_off(answer.len() - 4);
        answer.extend_from_slice(&[0x00, 0x06, 0x00]);
        answer.push(u8::try_from(named.len()).expect("a short name"));
        answer.extend_from_slice(named);
        answer.extend_from_slice(&end);
    }

    /// A test's own server of NTS on the loopback, going `wrong` as said:
    /// its key exchange's port and its time's, a client that trusts it, and
    /// -- where it is [`Wrong::Gone`] -- the socket that holds its time's
    /// port refusing, for as long as the test keeps it.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn standing(wrong: Wrong) -> ((u16, u16), NtsClient, Option<UdpSocket>) {
        let (certificate, key) = NtsServer::self_certified(NAME).expect("credentials");
        let server = NtsServer::presenting(certificate.as_bytes(), key.expose_secret().as_bytes())
            .expect("a server");
        let stream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bound");
        let (datagram, held, port) = time_s_socket(wrong);
        let ports = (stream.local_addr().expect("its port").port(), port);
        std::thread::spawn(move || {
            let (connection, _) = stream.accept().expect("a client");
            let mut tls = server.accept(connection).expect("a handshake");
            let mut asked = Vec::new();
            let mut chunk = [0_u8; 512];
            while served::complete(&asked).expect("a request").is_none() {
                let read = tls.read(&mut chunk).expect("read");
                asked.extend_from_slice(&chunk[..read]);
            }
            let Ok(Request::Ntpv4(algorithm)) = served::read(&asked) else {
                panic!("no request of NTPv4's");
            };
            let key = |direction| {
                let drawn = tls
                    .exported(
                        key_exchange::EXPORTER_LABEL,
                        &key_exchange::context(algorithm, direction),
                        algorithm.key_length(),
                    )
                    .expect("drawn");
                Key::new(algorithm, drawn).expect("a key")
            };
            let (from_client, to_client) = (
                key(Direction::ClientToServer),
                key(Direction::ServerToClient),
            );
            let mut answer = Request::Ntpv4(algorithm)
                .answer(&match wrong {
                    Wrong::Cookieless => Vec::new(),
                    _ => vec![vec![7_u8; 64]],
                })
                .expect("written");
            named(&mut answer, wrong);
            if let Wrong::Closing = wrong {
                answer.truncate(4);
            }
            tls.write_all(&answer).expect("answered");
            tls.close();
            let Some(datagram) = datagram else {
                return;
            };
            if let Wrong::Closing | Wrong::Naming | Wrong::NamingSix | Wrong::Cookieless = wrong {
                return;
            }
            let mut request = [0_u8; 1500];
            let (length, client) = datagram.recv_from(&mut request).expect("a request");
            let request = packet::read(&request[..length], &from_client).expect("a request");
            let said = Answer {
                leap: LeapIndicator::NoWarning,
                stratum: 2,
                precision: -20,
                root_delay: SignedDuration::ZERO,
                root_dispersion: SignedDuration::ZERO,
                reference_id: ReferenceId::NONE,
                reference_timestamp: Timestamp::default(),
                receive: super::now(),
                transmit: super::now(),
            };
            let answered = match wrong {
                Wrong::Unsealed => request.answer(&said, &[], &from_client),
                Wrong::Another => {
                    Packet::nts_request(vec![7_u8; 64], 0, PollInterval::from_exponent(4))
                        .expect("another request")
                        .0
                        .answer(&said, &[], &to_client)
                }
                Wrong::Refusing => request.negative_acknowledgement(),
                _ => request.answer(&said, &[], &to_client),
            }
            .expect("an answer");
            datagram.send_to(&answered, client).expect("sent");
        });
        (
            ports,
            NtsClient::trusting_only(
                certificate.as_bytes(),
                atomos_cryptography::tls::revocation::Authority::Project,
                Checked::Not(Unchecked::TestAuthority),
            )
            .expect("a client"),
            held,
        )
    }

    #[test]
    fn what_a_client_does_not_take_is_said_at_the_step_it_failed() {
        let localhost = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let failing = |wrong| {
            let (ports, client, _held) = standing(wrong);
            asked(&client, localhost, NAME, ports).expect_err("not taken")
        };
        let failed = |wrong| failing(wrong).why;
        let (ports, client, _held) = standing(Wrong::Not);
        let heard = asked(&client, localhost, NAME, ports).expect("answered");
        assert_eq!((heard.leap, heard.stratum), (0, 2));
        assert!(failed(Wrong::Closing).ends_with("closed before its answer ended"));
        assert!(failed(Wrong::Naming).ends_with("named the server \"ntp.example\""));
        // One named by an IPv6 address is asked over IPv6, where nothing
        // of the test's answers.
        assert!(failed(Wrong::NamingSix).starts_with("the time request to [::1]:"));
        assert!(failed(Wrong::Cookieless).ends_with("an NTS key exchange answer with no cookie"));
        assert!(failed(Wrong::Unsealed).contains(": no answer it takes: "));
        assert!(
            failed(Wrong::Another)
                .ends_with("the answer carries another request's identifier or origin")
        );
        // NTS's negative acknowledgement, and a port that refuses the time
        // request: each turned away, a refusal (M3.226).
        let refused = failing(Wrong::Refusing);
        assert!(
            refused
                .why
                .ends_with("answered with NTS's negative acknowledgement")
        );
        assert_eq!(refused.outcome, Outcome::Refused);
        let gone = failing(Wrong::Gone);
        assert!(gone.why.contains(": no answer: "), "{gone:?}");
        assert_eq!(gone.outcome, Outcome::Refused, "{gone:?}");
    }

    #[test]
    fn a_key_exchange_that_failed_on_its_socket_is_said_by_the_socket_s_error() {
        // Technique: fault injection below the TLS handshake -- a stream
        // that fails as a socket waited out, and as one reset. Oracle: the
        // outcome rules of M3.226: no answer, and a refusal, where
        // OpenSSL says only that the handshake failed.
        /// A socket that takes what is written and fails every read so.
        struct Broken(std::io::ErrorKind);
        impl std::io::Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(self.0.into())
            }
        }
        impl std::io::Write for Broken {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let (certificate, _) = NtsServer::self_certified(NAME).expect("credentials");
        let client = NtsClient::trusting_only(
            certificate.as_bytes(),
            atomos_cryptography::tls::revocation::Authority::Project,
            Checked::Not(Unchecked::TestAuthority),
        )
        .expect("a client");
        let at = std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, 4460));
        for (kind, outcome) in [
            (std::io::ErrorKind::TimedOut, Outcome::Silent),
            (std::io::ErrorKind::ConnectionReset, Outcome::Refused),
        ] {
            let Err(failing) = super::agreed(&client, NAME, at, Broken(kind)) else {
                panic!("a key exchange agreed over a socket that never answers");
            };
            assert_eq!(failing.outcome, outcome, "{kind:?}: {failing:?}");
            assert!(
                failing
                    .why
                    .starts_with("the key exchange at 127.0.0.1:4460: "),
                "{failing:?}"
            );
        }
    }

    #[test]
    fn a_clock_is_held_to_its_alarm_its_stratum_and_the_error_it_says_of_itself() {
        let heard = |leap, stratum, offset| Heard {
            leap,
            stratum,
            offset,
            delay: 2_000_000,
            root_delay: 4_000_000,
            root_dispersion: 3_000_000,
        };
        // The bound: 3 ms of dispersion, half 4 ms of root delay, half a
        // 2 ms round trip, and 10 ms of the prober's own -- 16 ms.
        for offset in [16_000_000, -16_000_000, 0] {
            assert!(matches!(
                judged(&heard(0, 2, offset), 10_000_000, "c"),
                Answered::Measured(said) if said.contains(", within 16000000 ns: ")
            ));
        }
        assert!(matches!(
            judged(&heard(1, 15, 16_000_001), 10_000_000, "c"),
            Answered::Failed(said) if said.starts_with("the offset is past its bound -- c: LI 1")
        ));
        // Stratum 1, a machine on the hypervisor's clock (its reference
        // the PHC), taken; 0 and 16 not.
        assert!(matches!(
            judged(&heard(0, 1, 0), 10_000_000, "c"),
            Answered::Measured(said) if said.starts_with("c: LI 0, stratum 1, ")
        ));
        // At stratum 1, a root distance of 100 ms at most: gw-berlin's
        // 1.02 s still to slew was a clock no reference keeps.
        let referenced = |root_dispersion| Heard {
            root_dispersion,
            ..heard(0, 1, 0)
        };
        assert!(matches!(
            judged(&referenced(98_000_000), 0, "c"),
            Answered::Measured(_)
        ));
        assert_eq!(
            judged(&referenced(98_000_001), 0, "c"),
            Answered::Failed(
                "c says its root distance is 100000001 ns at stratum 1, past the 100000000 ns a \
                 machine on its hypervisor's clock is kept within"
                    .to_owned()
            )
        );
        for stratum in [0, 16] {
            assert_eq!(
                judged(&heard(0, stratum, 0), 0, "c"),
                Answered::Failed(format!(
                    "c answers at stratum {stratum}, which no client takes"
                ))
            );
        }
        // A root distance of 1 s taken, with any offset within it; one a
        // nanosecond past refused, however small the offset.
        let far = |root_dispersion, offset| Heard {
            offset,
            root_dispersion,
            ..heard(0, 2, 0)
        };
        assert!(matches!(
            judged(&far(998_000_000, 1_000_000_000), 0, "c"),
            Answered::Measured(_)
        ));
        assert_eq!(
            judged(&far(998_000_001, 0), 0, "c"),
            Answered::Failed(
                "c says its root distance is 1000000001 ns, past the 1000000000 ns beyond which a \
                 client takes no clock (RFC 5905, MAXDIST)"
                    .to_owned()
            )
        );
        // Every leap indicator as the wire writes it.
        assert_eq!(
            [
                LeapIndicator::NoWarning,
                LeapIndicator::Leap61,
                LeapIndicator::Leap59,
                LeapIndicator::Unknown,
                LeapIndicator::Unsynchronised
            ]
            .map(leap_bits),
            [0, 1, 2, 3, 3]
        );
    }

    #[test]
    fn what_is_heard_is_said_on_a_line_and_read_back_whole() {
        let heard = Heard {
            leap: 0,
            stratum: 2,
            offset: -1_234,
            delay: 5_678,
            root_delay: 1_000_000,
            root_dispersion: 2_000_000,
        };
        assert_eq!(
            heard.written(),
            "leap 0 stratum 2 offset -1234 delay 5678 root-delay 1000000 root-dispersion 2000000"
        );
        assert_eq!(Heard::read(&heard.written()), Some(heard));
        for line in [
            "",
            "leap 0 stratum 2 offset -1234 delay 5678 root-delay 1000000",
            "leap x stratum 2 offset -1234 delay 5678 root-delay 1000000 root-dispersion 2000000",
            "leap 0 stratum 2 offset - delay 5678 root-delay 1000000 root-dispersion 2000000",
            "leap 0 strata 2 offset -1234 delay 5678 root-delay 1000000 root-dispersion 2000000",
        ] {
            assert_eq!(Heard::read(line), None, "{line}");
        }
    }
}
