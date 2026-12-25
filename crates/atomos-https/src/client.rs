// SPDX-License-Identifier: Apache-2.0

//! The one HTTPS client and what it is configured with: every client of
//! atomos's is made here, from a [`Configuration`] this crate finishes --
//! no proxy it was not handed, the environment's least of all -- over
//! this crate's TCP step and TLS step (CONTRIBUTING.md §5d rule 38).

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use atomos_cryptography::tls;
use ureq::unversioned::transport::Connector as _;

use crate::link::{LinkConnector, Links, Local};
use crate::request::Request;
use crate::resolver::{Asking, Patient, Resolver};
use crate::tcp::{TcpConnector, Through};
use crate::{Proxies, Servers, TlsConnector};

/// What a client is configured with: each field the HTTP library's own
/// default where it is not set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Configuration {
    /// Whether a plain-HTTP address -- a redirect's included -- is refused
    /// before anything is sent ([`crate::Error::HttpsRequired`]). Not by
    /// default.
    pub https_only: bool,
    /// The addresses of a host a connection is made to. Both families by
    /// default.
    pub family: Family,
    /// Whether an answer of a status of 400 or more is an
    /// [`crate::Error::Status`] rather than a [`crate::Response`]. It is by
    /// default.
    pub status_as_error: bool,
    /// How many redirects are followed, ten by default: one more is
    /// [`crate::Error::TooManyRedirects`]; with none, a redirect's answer
    /// is the answer.
    pub redirects: u32,
    /// Whether each address a request was redirected through is kept, to
    /// be read in [`crate::Response::history`]. Not by default.
    pub redirect_history: bool,
    /// How many connections are kept open between requests, in all. Ten by
    /// default.
    pub idle_connections: usize,
    /// How many connections to one host are kept open between requests.
    /// Three by default.
    pub idle_connections_per_host: usize,
    /// How long each step of a request may take.
    pub timeouts: Timeouts,
}

impl Default for Configuration {
    fn default() -> Self {
        Self {
            https_only: false,
            family: Family::Any,
            status_as_error: true,
            redirects: 10,
            redirect_history: false,
            idle_connections: 10,
            idle_connections_per_host: 3,
            timeouts: Timeouts::default(),
        }
    }
}

/// The addresses of a host a connection is made to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// IPv4 and IPv6 alike.
    Any,
    /// IPv4 alone.
    Ipv4,
}

/// How long each step of a request may take ([`crate::Step`]): none, for
/// as long as it takes, by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Timeouts {
    /// The whole of a request, from the first lookup to the answer's last
    /// byte.
    pub whole: Option<Duration>,
    /// The host's name looked up.
    pub resolve: Option<Duration>,
    /// The connection made, a proxy's tunnel and TLS's handshake among it.
    pub connect: Option<Duration>,
    /// The request's head sent.
    pub send_request: Option<Duration>,
    /// The request's body sent.
    pub send_body: Option<Duration>,
    /// The answer's head awaited.
    pub receive_response: Option<Duration>,
    /// The answer's body received.
    pub receive_body: Option<Duration>,
}

impl Configuration {
    /// The HTTP library's configuration of this one, finished: no proxy,
    /// the environment's least of all, the system's own name for a user
    /// agent ([`crate::USER_AGENT`]), and HTTPS alone where `https_only`
    /// says so whatever this one says. A status is never the library's
    /// error: the request takes it for one, where `status_as_error` says
    /// so, only after it judged the answer's framing ([`crate::Request`]).
    #[expect(
        clippy::disallowed_types,
        reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
    )]
    fn finished(self, https_only: bool) -> ureq::config::Config {
        let timeouts = self.timeouts;
        let builder = ureq::Agent::config_builder()
            .https_only(self.https_only || https_only)
            .ip_family(match self.family {
                Family::Any => ureq::config::IpFamily::Any,
                Family::Ipv4 => ureq::config::IpFamily::Ipv4Only,
            })
            .http_status_as_error(false)
            .max_redirects(self.redirects)
            .save_redirect_history(self.redirect_history)
            .max_idle_connections(self.idle_connections)
            .max_idle_connections_per_host(self.idle_connections_per_host)
            .timeout_global(timeouts.whole)
            .timeout_resolve(timeouts.resolve)
            .timeout_connect(timeouts.connect)
            .timeout_send_request(timeouts.send_request)
            .timeout_send_body(timeouts.send_body)
            .timeout_recv_response(timeouts.receive_response)
            .timeout_recv_body(timeouts.receive_body);
        crate::finished(builder)
    }
}

/// The one HTTPS client: requests made over it, its connections kept
/// between them as its configuration says. A clone is the same client,
/// its connections shared.
#[derive(Debug, Clone)]
pub struct Client {
    pub(crate) agent: ureq::Agent,
    /// Whether an answer of a status of 400 or more is an error
    /// ([`Configuration::status_as_error`]).
    pub(crate) status_as_error: bool,
}

impl Client {
    /// A client with `configuration`, asking the machine's resolver --
    /// again where it says its failure is temporary -- its connections over
    /// TLS where the address is `https`, trusting the machine's store, and
    /// through no proxy.
    #[must_use]
    pub fn new(configuration: Configuration) -> Self {
        Self::connecting(
            configuration,
            configuration.finished(false),
            TlsConnector::default(),
            Patient::default(),
        )
    }

    /// [`Client::new`], asking `resolver` for addresses.
    #[must_use]
    pub fn resolving(configuration: Configuration, resolver: impl Resolver) -> Self {
        Self::through(configuration, resolver, Proxies::default())
    }

    /// [`Client::resolving`], connecting through the proxy of `proxies` for
    /// the scheme of each address asked for, where it takes the host on the
    /// port asked for -- `resolver` never asked for that host, only for the
    /// proxy's own address: a tunnel to an `https` target opened through it
    /// first, TLS made with the target inside it; a plain-HTTP target asked
    /// of the proxy itself, each request in absolute form with the proxy's
    /// credentials (RFC 9112 section 3.2.2) -- GET and HEAD alone, any other
    /// method refused.
    #[must_use]
    #[expect(
        clippy::disallowed_methods,
        reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
    )]
    pub fn through(
        configuration: Configuration,
        resolver: impl Resolver,
        proxies: Proxies,
    ) -> Self {
        let through = Through {
            proxies,
            resolver: Arc::new(Asking(resolver)),
        };
        Self {
            agent: ureq::Agent::with_parts(
                configuration.finished(false),
                TcpConnector {
                    through: Some(through.clone()),
                }
                .chain(TlsConnector::default()),
                through,
            ),
            status_as_error: configuration.status_as_error,
        }
    }

    /// A client that trusts the roots `pem` holds, and only them -- not the
    /// machine's store: for a world a test stands up itself, whose servers
    /// are certified by an authority of its own and by nothing else. Its
    /// servers are atomos's own, so a connection ends only with TLS's
    /// closure: any other end it reads fails the request as
    /// [`crate::Error::Incomplete`], even after a response whole by its
    /// framing (decision 0261, amended 2026-12-23).
    ///
    /// # Errors
    ///
    /// [`tls::Error`] where `pem` holds no certificate OpenSSL reads.
    pub fn trusting_only(configuration: Configuration, pem: &str) -> Result<Self, tls::Error> {
        Ok(Self::made(
            configuration,
            tls::Client::trusting_only(pem.as_bytes())?,
        ))
    }

    /// [`Client::trusting_only`], presenting `certified` to every server
    /// that asks for a certificate: for a server whose own authority is the
    /// only one that may certify it, and which admits a client by a
    /// certificate that authority issued -- the project's telemetry
    /// receiver, taken by the project's root alone (decision 0122, item 7),
    /// and a world a test stands up itself. Its servers are atomos's own: a
    /// connection ends only with TLS's closure, as for
    /// [`Client::trusting_only`].
    ///
    /// # Errors
    ///
    /// [`tls::Error`] where `pem` holds no certificate OpenSSL reads.
    pub fn trusting_only_presenting(
        configuration: Configuration,
        pem: &str,
        certified: &tls::Certified,
    ) -> Result<Self, tls::Error> {
        Ok(Self::made(
            configuration,
            tls::Client::trusting_only_presenting(pem.as_bytes(), certified)?,
        ))
    }

    /// A client for one device of the local network that certifies itself
    /// -- a scanner (decision 0224) -- its connections taking the device by
    /// the key `confirmed` names and by nothing else: no authority, no name
    /// ([`tls::Device`]). With nothing confirmed, no request is made: the
    /// handshake ends at the device's certificate, and the error says what
    /// it showed ([`crate::Error::device_refusal`]). It asks `https`
    /// addresses alone, whatever `configuration` says: a plain `http` one is
    /// refused before anything is sent, so that no caller reaches a device
    /// past its key by the scheme it writes.
    #[must_use]
    pub fn for_device(configuration: Configuration, confirmed: Option<tls::Fingerprint>) -> Self {
        Self::connecting(
            configuration,
            configuration.finished(true),
            TlsConnector {
                client: OnceLock::new(),
                device: Some((OnceLock::new(), confirmed)),
                servers: Servers::Others,
            },
            Patient::default(),
        )
    }

    /// A client whose requests go over `links`, a device's links that carry
    /// one exchange at a time -- a scanner's interfaces of IPP over USB
    /// (decision 0305) -- each request over a free link, `http://localhost`
    /// its one address ([`crate::Link`]). No connection is kept idle between
    /// requests, whatever `configuration` says: a link is given back after
    /// each exchange, as another request may need it. Nor is HTTPS asked
    /// for: that one address is plain, the link the device's own wire, as
    /// [`Client::for_device`] asks for HTTPS whatever its configuration says.
    #[must_use]
    #[expect(
        clippy::disallowed_methods,
        reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
    )]
    pub fn over(configuration: Configuration, links: Arc<Links>) -> Self {
        let configuration = Configuration {
            idle_connections: 0,
            https_only: false,
            ..configuration
        };
        Self {
            agent: ureq::Agent::with_parts(
                configuration.finished(false),
                LinkConnector { links },
                Local,
            ),
            status_as_error: configuration.status_as_error,
        }
    }

    /// A client with `configuration`, asking the machine's resolver, its
    /// connections over TLS made by `client` where the address is `https`:
    /// a client of atomos's own servers, which trusts roots atomos holds.
    fn made(configuration: Configuration, client: tls::Client) -> Self {
        Self::connecting(
            configuration,
            configuration.finished(false),
            TlsConnector {
                client: OnceLock::from(client),
                device: None,
                servers: Servers::Own,
            },
            Patient::default(),
        )
    }

    /// A client of `configuration`, the HTTP library's `config` of it, its
    /// TLS step `tls`, asking `resolver`.
    #[expect(
        clippy::disallowed_methods,
        clippy::disallowed_types,
        reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
    )]
    fn connecting(
        configuration: Configuration,
        config: ureq::config::Config,
        tls: TlsConnector,
        resolver: impl ureq::unversioned::resolver::Resolver,
    ) -> Self {
        Self {
            agent: ureq::Agent::with_parts(config, TcpConnector::default().chain(tls), resolver),
            status_as_error: configuration.status_as_error,
        }
    }

    /// A `GET` of `url`.
    #[must_use]
    pub fn get(&self, url: &str) -> Request {
        Request::bodiless(self.agent.get(url), self.status_as_error)
    }

    /// A `HEAD` of `url`.
    #[must_use]
    pub fn head(&self, url: &str) -> Request {
        Request::bodiless(self.agent.head(url), self.status_as_error).of_head()
    }

    /// A `DELETE` of `url`.
    #[must_use]
    pub fn delete(&self, url: &str) -> Request {
        Request::bodiless(self.agent.delete(url), self.status_as_error)
    }

    /// A `POST` to `url`.
    #[must_use]
    pub fn post(&self, url: &str) -> Request {
        Request::bodied(self.agent.post(url), self.status_as_error)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Client, Configuration, Family, Timeouts};

    /// The user agent `config` names: its own, or none where it names the
    /// library's.
    #[expect(
        clippy::disallowed_types,
        reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
    )]
    fn user_agent(config: &ureq::config::Config) -> Option<String> {
        match config.user_agent() {
            ureq::config::AutoHeaderValue::Provided(named) => Some(named.to_string()),
            _ => None,
        }
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        clippy::disallowed_types,
        reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
    )]
    fn a_configuration_left_as_it_is_is_the_library_s_own_without_a_proxy_and_names_the_system() {
        let made = Client::new(Configuration::default());
        let (config, own) = (made.agent.config(), ureq::config::Config::default());
        assert_eq!(config.https_only(), own.https_only());
        assert_eq!(config.ip_family(), own.ip_family());
        // A status is judged by the request, after the answer's framing.
        assert!(!config.http_status_as_error());
        assert!(made.status_as_error);
        assert_eq!(config.max_redirects(), own.max_redirects());
        assert_eq!(config.save_redirect_history(), own.save_redirect_history());
        assert_eq!(config.max_idle_connections(), own.max_idle_connections());
        assert_eq!(
            config.max_idle_connections_per_host(),
            own.max_idle_connections_per_host()
        );
        assert_eq!(user_agent(config).as_deref(), Some(crate::USER_AGENT));
        let (timeouts, defaults) = (config.timeouts(), own.timeouts());
        assert_eq!(
            [
                timeouts.global,
                timeouts.resolve,
                timeouts.connect,
                timeouts.send_request,
                timeouts.send_body,
                timeouts.recv_response,
                timeouts.recv_body,
            ],
            [
                defaults.global,
                defaults.resolve,
                defaults.connect,
                defaults.send_request,
                defaults.send_body,
                defaults.recv_response,
                defaults.recv_body,
            ]
        );
        assert!(config.proxy().is_none());
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
    )]
    fn each_knob_of_a_configuration_reaches_the_client() {
        let configuration = Configuration {
            https_only: true,
            family: Family::Ipv4,
            status_as_error: false,
            redirects: 2,
            redirect_history: true,
            idle_connections: 7,
            idle_connections_per_host: 1,
            timeouts: Timeouts {
                whole: Some(Duration::from_secs(1)),
                resolve: Some(Duration::from_secs(2)),
                connect: Some(Duration::from_secs(3)),
                send_request: Some(Duration::from_secs(4)),
                send_body: Some(Duration::from_secs(5)),
                receive_response: Some(Duration::from_secs(6)),
                receive_body: Some(Duration::from_secs(7)),
            },
        };
        let made = Client::new(configuration);
        let config = made.agent.config();
        assert!(config.https_only());
        assert_eq!(config.ip_family(), ureq::config::IpFamily::Ipv4Only);
        assert!(!config.http_status_as_error());
        assert!(!made.status_as_error);
        assert_eq!(config.max_redirects(), 2);
        assert!(config.save_redirect_history());
        assert_eq!(config.max_idle_connections(), 7);
        assert_eq!(config.max_idle_connections_per_host(), 1);
        assert_eq!(user_agent(config).as_deref(), Some(crate::USER_AGENT));
        let timeouts = config.timeouts();
        assert_eq!(
            [
                timeouts.global,
                timeouts.resolve,
                timeouts.connect,
                timeouts.send_request,
                timeouts.send_body,
                timeouts.recv_response,
                timeouts.recv_body,
            ],
            [1, 2, 3, 4, 5, 6, 7].map(|seconds| Some(Duration::from_secs(seconds)))
        );
        // A device's client asks over HTTPS alone whatever it is told; any
        // other as it is told.
        let plain = Configuration::default();
        assert!(Client::for_device(plain, None).agent.config().https_only());
        assert!(!Client::new(plain).agent.config().https_only());
        // A client over a device's links keeps no connection idle, whatever
        // it is told: a link goes back after each exchange. Nor does it ask
        // for HTTPS, told to (as `configuration` is): its one address,
        // `http://localhost`, would be refused for every request.
        assert!(configuration.https_only);
        let over = Client::over(configuration, crate::Links::new(Vec::new(), None));
        assert!(!over.agent.config().https_only());
        assert_eq!(over.agent.config().max_idle_connections(), 0);
        assert_eq!(over.agent.config().max_idle_connections_per_host(), 1);
    }
}
