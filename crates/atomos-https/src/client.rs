// SPDX-License-Identifier: Apache-2.0

//! The one client's requests: a [`Client`] made for a program's
//! [`Policy`], its [`Request`]s made of an address, headers and -- for a
//! request that carries one -- a body, and each answered as an
//! [`Answer`] whose body is read within the [`Bound`] the request states.
//! Its types are this crate's own, so that no caller names the HTTP
//! library under it: that library is atomos-https's alone (CONTRIBUTING.md
//! §5d rule 38).

use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Read};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use atomos_cryptography::approved::Need;
use atomos_cryptography::tls;
use ureq::unversioned::resolver::{ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::NextTimeout;

use crate::policy::{Family, Idle, Lookups, Policy, Reach, Scheme, Steps};
use crate::{Answer, Bound, Configuration, Failure, Links, Patient, Proxies};

/// A program's client: its [`Policy`], and the hosts the configuration
/// handed it ([`Client::reaching`]). A clone shares its connections and
/// the hosts handed to it.
#[derive(Clone)]
pub struct Client {
    agent: ureq::Agent,
    policy: Policy,
    reached: Reached,
}

impl fmt::Debug for Client {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Client")
            .field("policy", &self.policy)
            .field("reached", &self.reached.handed())
            .finish_non_exhaustive()
    }
}

impl Client {
    /// A client of `policy`, trusting the machine's store, asking the
    /// machine's resolver -- again where it says its failure is temporary
    /// -- and through no proxy.
    #[must_use]
    pub fn new(policy: Policy) -> Self {
        let reached = Reached::of(&policy);
        Self::of(
            policy,
            crate::agent_resolving(configuration(&policy), Lookup::of(&policy), reached.clone()),
            reached,
        )
    }

    /// [`Client::new`], connecting through the proxy of `proxies` for the
    /// scheme of each address asked for, where it takes the host on the
    /// port asked for ([`Proxies::taking`]), keeping up to `per_host`
    /// connections to one host between requests -- eight times as many in
    /// all -- where its policy keeps any ([`Idle::Kept`]), and giving up
    /// each wait for input -- before an answer begins and within its body
    /// alike -- once nothing has arrived for `still`: a peer alive but
    /// silent is said as [`crate::StoodStill`] ([`crate::stood_still`])
    /// rather than waited out for the whole of a body's time.
    #[must_use]
    pub fn through(policy: Policy, proxies: Proxies, (per_host, still): (usize, Duration)) -> Self {
        let reached = Reached::of(&policy);
        Self::of(
            policy,
            crate::agent_standing_still(
                keeping(&policy, per_host),
                Lookup::of(&policy),
                (proxies, reached.clone()),
                still,
            ),
            reached,
        )
    }

    /// A client of `policy` that trusts the roots `pem` holds, and only
    /// them -- not the machine's store: for a world a test stands up
    /// itself, or a service whose own authority alone certifies it (a
    /// cluster's API servers). Its servers are atomos's own, so a
    /// connection ends only with TLS's closure ([`crate::Incomplete`]).
    ///
    /// # Errors
    ///
    /// [`tls::Error`] where `pem` holds no certificate OpenSSL reads.
    pub fn trusting_only(policy: Policy, pem: &str) -> Result<Self, tls::Error> {
        let reached = Reached::of(&policy);
        Ok(Self::of(
            policy,
            crate::agent_trusting_only(
                configuration(&policy),
                pem,
                Lookup::of(&policy),
                reached.clone(),
            )?,
            reached,
        ))
    }

    /// [`Client::trusting_only`], presenting `certified` to every server
    /// that asks for a certificate: the project's telemetry receiver,
    /// taken by the project's root alone (decision 0122, item 7), and a
    /// world a test stands up itself.
    ///
    /// # Errors
    ///
    /// [`tls::Error`] where `pem` holds no certificate OpenSSL reads.
    pub fn trusting_only_presenting(
        policy: Policy,
        pem: &str,
        certified: &tls::Certified,
    ) -> Result<Self, tls::Error> {
        let reached = Reached::of(&policy);
        Ok(Self::of(
            policy,
            crate::agent_trusting_presenting(
                configuration(&policy),
                (pem, certified),
                None,
                Lookup::of(&policy),
                reached.clone(),
            )?,
            reached,
        ))
    }

    /// A client of `policy` for one server that is not atomos's, certified
    /// by the authority `pem` holds alone, presenting `certified` to it:
    /// the telemetry receiver outside the project's domain, by the
    /// authority the project names (decision 0122). It is asked as every
    /// server that is not atomos's is, as its declared exception in
    /// `exceptions` allows where one names it
    /// ([`tls::Client::trusting_authority_presenting`]).
    ///
    /// # Errors
    ///
    /// [`tls::Error`] where `pem` holds no certificate OpenSSL reads.
    pub fn trusting_authority_presenting(
        policy: Policy,
        pem: &str,
        certified: &tls::Certified,
        exceptions: &tls::Exceptions,
    ) -> Result<Self, tls::Error> {
        let reached = Reached::of(&policy);
        Ok(Self::of(
            policy,
            crate::agent_trusting_presenting(
                configuration(&policy),
                (pem, certified),
                Some(exceptions),
                Lookup::of(&policy),
                reached.clone(),
            )?,
            reached,
        ))
    }

    /// A client for one device of the local network that certifies itself
    /// -- a scanner, a printer (decision 0224) -- its connections taking the
    /// device by the key `confirmed` names and by nothing else. With
    /// nothing confirmed, no request is made: the handshake ends at the
    /// device's certificate, and the failure says what it showed
    /// ([`Failure::device_refusal`]). Each connection is watched for the
    /// device's network gone, and none kept idle.
    #[must_use]
    pub fn for_device(policy: Policy, confirmed: Option<tls::Fingerprint>) -> Self {
        let reached = Reached::of(&policy);
        Self::of(
            policy,
            crate::agent_for_device(configuration(&policy), confirmed, reached.clone()),
            reached,
        )
    }

    /// A client whose requests go over `links`, one exchange a link -- a
    /// device's interfaces of IPP over USB (decision 0305): `http://localhost`
    /// its one address.
    #[must_use]
    pub fn over(policy: Policy, links: Arc<Links>) -> Self {
        let reached = Reached::of(&policy);
        Self::of(
            policy,
            crate::agent_over(configuration(&policy), links, reached.clone()),
            reached,
        )
    }

    /// [`Client::new`], every connection made to `address` whatever host
    /// a request's address names, as curl's `--connect-to` makes it: a
    /// device reached at a port its address leaves out.
    #[must_use]
    pub fn connecting_to(policy: Policy, address: SocketAddr) -> Self {
        let reached = Reached::of(&policy);
        Self::of(
            policy,
            crate::agent_resolving(configuration(&policy), Lookup::At(address), reached.clone()),
            reached,
        )
    }

    const fn of(policy: Policy, agent: ureq::Agent, reached: Reached) -> Self {
        Self {
            agent,
            policy,
            reached,
        }
    }

    /// This client, reaching the host of `address` too: one the
    /// configuration names, or a test's server -- for a policy whose reach
    /// is [`Reach::Named`]. An address with no host adds none. Its clones
    /// reach it too: they are the one client.
    #[must_use]
    pub fn reaching(self, address: &str) -> Self {
        if let Some(host) = host_of(address) {
            self.reached.hand(host);
        }
        self
    }

    /// A `GET` of `address`.
    #[must_use]
    pub fn get(&self, address: &str) -> Request<'_, Bodiless> {
        self.request(Bodiless::Get, address)
    }

    /// A `HEAD` of `address`.
    #[must_use]
    pub fn head(&self, address: &str) -> Request<'_, Bodiless> {
        self.request(Bodiless::Head, address)
    }

    /// A `DELETE` of `address`.
    #[must_use]
    pub fn delete(&self, address: &str) -> Request<'_, Bodiless> {
        self.request(Bodiless::Delete, address)
    }

    /// A `POST` to `address`.
    #[must_use]
    pub fn post(&self, address: &str) -> Request<'_, Bodied> {
        self.request(Bodied::Post, address)
    }

    /// A `PUT` to `address`: its body written over what the address holds.
    #[must_use]
    pub fn put(&self, address: &str) -> Request<'_, Bodied> {
        self.request(Bodied::Put, address)
    }

    fn request<M>(&self, method: M, address: &str) -> Request<'_, M> {
        Request {
            client: self,
            method,
            address: address.to_owned(),
            headers: Vec::new(),
            steps: None,
            whole: None,
        }
    }

    /// Whether its policy lets it reach `address`'s host: under
    /// [`Reach::Named`], never an address whose host cannot be read.
    fn reaches(&self, address: &str) -> bool {
        host_of(address).map_or(self.reached.named.is_none(), |host| {
            self.reached.holds(&host)
        })
    }
}

/// The hosts a client reaches: those its policy names and those handed to
/// it ([`Client::reaching`]) -- or any, where its policy reaches any host.
/// Shared by the client, its clones and its agent's resolver, which holds
/// every hop of a request to them, a redirect's included ([`Confined`]).
#[derive(Debug, Clone)]
pub(crate) struct Reached {
    named: Option<&'static [&'static str]>,
    handed: Arc<RwLock<Vec<String>>>,
    /// What atomos itself fetches from them, where anything
    /// ([`Policy::need`]).
    need: Option<Need>,
}

impl Reached {
    /// The hosts `policy` reaches, none handed yet.
    pub(crate) fn of(policy: &Policy) -> Self {
        Self {
            named: match policy.reach() {
                Reach::Named(named) => Some(named),
                Reach::Any(_) => None,
            },
            handed: Arc::default(),
            need: policy.need(),
        }
    }

    /// Any host: the reach of an agent a test of this crate makes without
    /// a policy.
    #[cfg(test)]
    pub(crate) fn any() -> Self {
        Self {
            named: None,
            handed: Arc::default(),
            need: None,
        }
    }

    /// What atomos itself fetches from them, where anything: its TLS
    /// asks the servers approved for it as approved
    /// ([`atomos_cryptography::tls::Client::machine_for`]).
    pub(crate) const fn need(&self) -> Option<Need> {
        self.need
    }

    /// Whether `host`, in lower case and without an IPv6 literal's
    /// brackets, is one of them.
    fn holds(&self, host: &str) -> bool {
        self.named.is_none_or(|named| {
            named.iter().any(|named| named.eq_ignore_ascii_case(host))
                || self
                    .handed
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .iter()
                    .any(|handed| handed == host)
        })
    }

    /// `host` handed to them.
    fn hand(&self, host: String) {
        self.handed
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .push(host);
    }

    /// The hosts handed to them, in the order they were.
    fn handed(&self) -> Vec<String> {
        self.handed
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// A resolver that asks the one it holds for a host its client reaches
/// alone: every hop of a request -- the first, and each a redirect leads
/// to -- is held to the client's [`Reached`] before its name is looked up
/// or a connection made, and a host outside them is refused as
/// [`Outside`].
#[derive(Debug)]
pub(crate) struct Confined<R> {
    pub(crate) reached: Reached,
    pub(crate) asked: R,
}

impl<R: Resolver> Resolver for Confined<R> {
    #[expect(
        clippy::disallowed_types,
        reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
    )]
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let host = uri.host().map(|host| {
            host.trim_start_matches('[')
                .trim_end_matches(']')
                .to_ascii_lowercase()
        });
        match host {
            Some(host) if !self.reached.holds(&host) => {
                Err(ureq::Error::Io(io::Error::other(Outside(host))))
            }
            _ => self.asked.resolve(uri, config, timeout),
        }
    }
}

/// A hop of a request to the host it holds, which its client does not
/// reach: what [`Confined`] refuses with, read back as
/// [`Failure::RedirectedOutside`].
#[derive(Debug, thiserror::Error)]
#[error("{0} is no host its program reaches")]
pub(crate) struct Outside(pub(crate) String);

/// The host `address` names, in lower case and without an IPv6 literal's
/// brackets: none where it is no address with a host.
fn host_of(address: &str) -> Option<String> {
    Address::read(address).map(|address| address.host)
}

/// An address a request is made to, read as the client reads it (RFC 3986
/// section 3): its scheme, its host and its port -- the one reader of an
/// address's parts for every caller of the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    scheme: String,
    host: String,
    port: u16,
}

impl Address {
    /// The address `text` is, where it is an absolute one with a scheme of
    /// HTTP's and a host: none for any other text.
    #[must_use]
    pub fn read(text: &str) -> Option<Self> {
        let uri: ureq::http::Uri = text.parse().ok()?;
        let scheme = uri.scheme_str()?.to_ascii_lowercase();
        let default = match scheme.as_str() {
            "https" => 443,
            "http" => 80,
            _ => return None,
        };
        let host = uri
            .host()?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        Some(Self {
            port: uri.port_u16().unwrap_or(default),
            scheme,
            host,
        })
    }

    /// Its scheme, `https` or `http`.
    #[must_use]
    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    /// Its host, in lower case, an IPv6 address without its brackets.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Its port: the one it writes, or its scheme's.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Its host and port as a `Host` header names them, an IPv6 address in
    /// brackets (RFC 9110 section 7.2).
    #[must_use]
    pub fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// What `policy` configures its client's agent with: its deadline and
/// steps, its scheme, redirects, addresses and idle connections, every
/// redirect recorded and every status an answer.
fn configuration(policy: &Policy) -> Configuration {
    let steps = policy.step_times();
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(policy.deadline()))
        .timeout_resolve(steps.resolve)
        .timeout_connect(steps.connect)
        .timeout_send_request(steps.send)
        .timeout_send_body(steps.send_body)
        .timeout_recv_response(steps.answer)
        .https_only(matches!(policy.scheme(), Scheme::Https))
        .max_redirects(policy.redirects())
        .save_redirect_history(true)
        .http_status_as_error(false)
        .ip_family(match policy.family() {
            Family::Any => ureq::config::IpFamily::Any,
            Family::V4 => ureq::config::IpFamily::Ipv4Only,
        });
    match policy.idle() {
        Idle::Kept => config,
        Idle::Closed(_) => config
            .max_idle_connections(0)
            .max_idle_connections_per_host(0),
    }
}

/// [`configuration`] of `policy`, keeping up to `per_host` connections to
/// one host between requests and eight times as many in all, where the
/// policy keeps any ([`Client::through`]).
fn keeping(policy: &Policy, per_host: usize) -> Configuration {
    match policy.idle() {
        Idle::Kept => configuration(policy)
            .max_idle_connections_per_host(per_host)
            .max_idle_connections(per_host.saturating_mul(8)),
        Idle::Closed(_) => configuration(policy),
    }
}

/// The method of a request that carries no body, made by
/// [`Request::call`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bodiless {
    /// `GET`.
    Get,
    /// `HEAD`.
    Head,
    /// `DELETE`.
    Delete,
}

/// The method of a request that carries one, made by [`Request::send`] or
/// [`Request::send_from`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bodied {
    /// `POST`.
    Post,
    /// `PUT`.
    Put,
}

/// A request of a [`Client`]'s, made by [`Request::call`] -- or, with its
/// body, [`Request::send`] -- and answered within the [`Bound`] it states;
/// `M` its method, which says which.
pub struct Request<'a, M> {
    client: &'a Client,
    method: M,
    address: String,
    headers: Vec<(String, String)>,
    steps: Option<Steps>,
    whole: Option<Duration>,
}

impl<M: fmt::Debug> fmt::Debug for Request<'_, M> {
    /// Its method and the times it states -- never its address or its
    /// headers, which may carry a secret (§6).
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Request")
            .field("method", &self.method)
            .field("steps", &self.steps)
            .field("whole", &self.whole)
            .finish_non_exhaustive()
    }
}

impl<M> Request<'_, M> {
    /// This request with the header `name` of `value`: in place of one the
    /// client writes itself -- a `User-Agent` a service's terms ask for, a
    /// device's `Host`.
    #[must_use]
    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    /// This request with `steps` in place of its policy's: a device's page,
    /// which takes longer to come than its documents.
    #[must_use]
    pub const fn steps(mut self, steps: Steps) -> Self {
        self.steps = Some(steps);
        self
    }

    /// This request with `whole` for all of it in place of its policy's
    /// deadline: a blob, whose time is reckoned from its size.
    #[must_use]
    pub const fn within(mut self, whole: Duration) -> Self {
        self.whole = Some(whole);
        self
    }

    /// `request` of the library's, this request's headers and times on it,
    /// and `bound`'s time for its answer's body.
    #[expect(
        clippy::disallowed_methods,
        reason = "configures one request of an agent atomos-https made: its times (CONTRIBUTING.md §5d rule 38)"
    )]
    fn made<T>(
        &self,
        mut request: ureq::RequestBuilder<T>,
        bound: Bound,
    ) -> ureq::RequestBuilder<T> {
        for (name, value) in &self.headers {
            request = request.header(name.as_str(), value.as_str());
        }
        let policy = self.client.policy;
        let steps = self.steps.unwrap_or(policy.step_times());
        request
            .config()
            .timeout_global(Some(self.whole.unwrap_or(policy.deadline())))
            .timeout_resolve(steps.resolve)
            .timeout_connect(steps.connect)
            .timeout_send_request(steps.send)
            .timeout_send_body(steps.send_body)
            .timeout_recv_response(steps.answer)
            .timeout_recv_body(Some(bound.within()))
            .build()
    }

    /// Whether its client reaches its address's host: none is asked that
    /// its program does not reach.
    fn reached(&self) -> Result<(), Failure> {
        if self.client.reaches(&self.address) {
            Ok(())
        } else {
            Err(Failure::Unreached)
        }
    }

    /// What `error` of the library's is: a hop refused by the client's
    /// resolver ([`Outside`]) said with the host the request was made to
    /// and the one a redirect led to, any other as [`Failure`] says it.
    fn failed(&self, error: ureq::Error) -> Failure {
        match error {
            ureq::Error::Io(source)
                if source
                    .get_ref()
                    .and_then(|inner| inner.downcast_ref::<Outside>())
                    .is_some() =>
            {
                Failure::RedirectedOutside {
                    from: host_of(&self.address).unwrap_or_default(),
                    to: source
                        .into_inner()
                        .and_then(|inner| inner.downcast::<Outside>().ok())
                        .map_or_else(String::new, |outside| outside.0),
                }
            }
            error => Failure::from(error),
        }
    }
}

impl Request<'_, Bodiless> {
    /// The request made, its answer's body to be read within `bound`.
    ///
    /// # Errors
    ///
    /// [`Failure`], where no answer came: its host none its program
    /// reaches ([`Failure::Unreached`]), nor one a redirect led to
    /// ([`Failure::RedirectedOutside`]), a step that took too long, a
    /// connection or TLS that failed.
    pub fn call(self, bound: Bound) -> Result<Answer, Failure> {
        self.reached()?;
        let agent = &self.client.agent;
        let response = match self.method {
            Bodiless::Get => self.made(agent.get(&self.address), bound).call(),
            Bodiless::Head => self.made(agent.head(&self.address), bound).call(),
            Bodiless::Delete => self.made(agent.delete(&self.address), bound).call(),
        }
        .map_err(|error| self.failed(error))?;
        Ok(Answer::new(response, bound))
    }
}

impl Request<'_, Bodied> {
    /// The request made with `body`, its answer's body to be read within
    /// `bound`.
    ///
    /// # Errors
    ///
    /// As [`Request::call`].
    pub fn send(self, body: &[u8], bound: Bound) -> Result<Answer, Failure> {
        self.reached()?;
        let response = self
            .made(self.bodied(), bound)
            .send(body)
            .map_err(|error| self.failed(error))?;
        Ok(Answer::new(response, bound))
    }

    /// The request made with the body `body` reads, sent as it is read --
    /// in chunks, its length unknown until it ends: a print job's
    /// document.
    ///
    /// # Errors
    ///
    /// As [`Request::call`]; a failed read of `body` is the connection's.
    pub fn send_from(self, body: &mut impl Read, bound: Bound) -> Result<Answer, Failure> {
        self.reached()?;
        let response = self
            .made(self.bodied(), bound)
            .send(ureq::SendBody::from_reader(body))
            .map_err(|error| self.failed(error))?;
        Ok(Answer::new(response, bound))
    }

    /// The library's request of its method, to its address.
    fn bodied(&self) -> ureq::RequestBuilder<ureq::typestate::WithBody> {
        let agent = &self.client.agent;
        match self.method {
            Bodied::Post => agent.post(&self.address),
            Bodied::Put => agent.put(&self.address),
        }
    }
}

/// The resolver of a policy's client: the machine's, asked again where it
/// says its failure is temporary ([`Patient`]), and remembering each host
/// for as long as the client lasts where its policy says so; or one
/// address for every host ([`Client::connecting_to`]).
#[derive(Debug)]
pub(crate) enum Lookup {
    Each(Patient),
    Remembered(Remembering),
    At(SocketAddr),
}

impl Lookup {
    /// `policy`'s.
    pub(crate) fn of(policy: &Policy) -> Self {
        match policy.lookups() {
            Lookups::Each => Self::Each(Patient::default()),
            Lookups::Remembered(_) => Self::Remembered(Remembering::default()),
        }
    }
}

impl Resolver for Lookup {
    #[expect(
        clippy::disallowed_types,
        reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
    )]
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        match self {
            Self::Each(patient) => patient.resolve(uri, config, timeout),
            Self::Remembered(remembering) => remembering.resolve(uri, config, timeout),
            Self::At(address) => {
                let mut addresses = self.empty();
                addresses.push(*address);
                Ok(addresses)
            }
        }
    }
}

/// The machine's resolver, asked once for each scheme, host and port for
/// as long as the client lasts -- and again, a few times, where it says its
/// failure is temporary ([`Patient`]).
///
/// The library asks for a name at every request, a kept connection or
/// not, and a resolver that loses a question is waited out by the C
/// library for five seconds before it asks again. Measured on a build
/// machine whose router lost about every other one: a fresh build fetching
/// seventy-six packages, one after another, stood still for five seconds at
/// every third, and took more than twice as long as apt fetching them
/// itself. A build lasts minutes; an address the archive moves within one
/// is the next build's to find.
#[derive(Debug, Default)]
pub(crate) struct Remembering<R = Patient> {
    asked: R,
    known: Mutex<BTreeMap<String, ResolvedSocketAddrs>>,
}

impl<R: Resolver> Resolver for Remembering<R> {
    #[expect(
        clippy::disallowed_types,
        reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
    )]
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let host = format!(
            "{}://{}",
            uri.scheme_str().unwrap_or_default(),
            uri.authority()
                .map_or_default(ureq::http::uri::Authority::as_str)
        );
        // Confined while the resolver is asked, so that requests to one host
        // made at once -- the archive's release files, the first packages
        // of a build -- ask it once between them rather than each: several
        // lookups at once of one name once stalled a build five seconds.
        let mut known = self.known.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(addresses) = known.get(&host) {
            return Ok(addresses.clone());
        }
        let addresses = self.asked.resolve(uri, config, timeout)?;
        known.insert(host, addresses.clone());
        Ok(addresses)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::{SocketAddr, TcpListener};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::thread::JoinHandle;
    use std::time::Duration;

    use atomos_cryptography::approved::Need;
    use atomos_cryptography::tls::Uninterrupted;
    use atomos_testkit::timeout::Timeout;
    use ureq::unversioned::resolver::{ResolvedSocketAddrs, Resolver};
    use ureq::unversioned::transport::NextTimeout;

    use super::{Client, Lookup, Reached, Remembering, configuration, host_of, keeping};
    use crate::policy::{
        self, ARCHIVE, FEEDS, Family, Idle, PLAIN_MIRROR, REGISTRY, Scheme, Steps,
    };
    use crate::tests::{Loopback, Server, certificates, config, directory};
    use crate::{Bound, Failure, Step};

    /// A bound every answer of these tests is read within.
    fn bound() -> Bound {
        Bound::new(1 << 10, Timeout::Answer.duration())
    }

    /// A server of plain HTTP on the loopback that answers one connection
    /// for each of `answers`, in turn, with it: its address, and each
    /// request's head and body as it heard them.
    fn answering(answers: Vec<String>) -> (String, JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let server = std::thread::spawn(move || {
            let mut heard = Vec::new();
            for answer in answers {
                let (stream, _) = listener.accept().expect("a connection");
                let mut stream = Uninterrupted::new(stream, Timeout::Answer.duration());
                let mut asked = Vec::new();
                let mut byte = [0_u8];
                while !asked.ends_with(b"\r\n\r\n")
                    && stream.read(&mut byte).is_ok_and(|read| read == 1)
                {
                    asked.push(byte[0]);
                }
                let fields = String::from_utf8_lossy(&asked).into_owned();
                let chunked = fields
                    .to_ascii_lowercase()
                    .contains("transfer-encoding: chunked");
                if chunked {
                    while !asked.ends_with(b"0\r\n\r\n")
                        && stream.read(&mut byte).is_ok_and(|read| read == 1)
                    {
                        asked.push(byte[0]);
                    }
                }
                let length = fields
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length: ")
                            .map(str::to_owned)
                    })
                    .and_then(|length| length.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                let mut body = vec![0_u8; length];
                stream.read_exact(&mut body).expect("the request's body");
                asked.extend(body);
                heard.push(String::from_utf8_lossy(&asked).into_owned());
                stream.write_all(answer.as_bytes()).expect("the answer");
            }
            heard
        });
        (format!("http://127.0.0.1:{port}/"), server)
    }

    /// An answer of `status`, its body `body`, and `more` headers.
    fn answer(status: &str, more: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n{more}\r\n{body}",
            body.len()
        )
    }

    /// A program's policy over plain HTTP, for a test's server on the
    /// loopback.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's server on the loopback, asked over plain HTTP (CONTRIBUTING.md §5d rule 38)"
    )]
    fn plain(policy: policy::Policy) -> policy::Policy {
        policy.plain("a test's server on the loopback")
    }

    /// Requirement: a client presenting the machine's certificate is made
    /// by the roots it is handed alone -- atomos's own authority's, or the
    /// outside one the project names (decision 0122) -- and none where
    /// they hold no certificate. Technique: each constructor, with a root
    /// and with none. Oracle: whether a client is made.
    #[test]
    fn a_client_presenting_a_certificate_is_made_by_the_roots_it_is_handed_alone() {
        use atomos_cryptography::tls;

        let (certificate, key) =
            tls::NtsServer::self_certified("shipper.test").expect("credentials");
        let certified = tls::Certified::read(
            certificate.as_bytes(),
            &atomos_secret::bytes(key.expose_secret().as_bytes()),
        )
        .expect("read");
        let none = tls::Exceptions::none();
        for pem in [certificate.as_str(), ""] {
            assert_eq!(
                Client::trusting_only_presenting(policy::NODE, pem, &certified).is_ok(),
                !pem.is_empty()
            );
            assert_eq!(
                Client::trusting_authority_presenting(policy::NODE, pem, &certified, &none).is_ok(),
                !pem.is_empty()
            );
        }
    }

    /// A request to a host its program's policy names nowhere, and no
    /// configuration handed in, is refused before anything is sent -- no
    /// name looked up, no connection made (`.invalid` resolves nowhere);
    /// handed in, the host is asked; a policy that reaches any host asks
    /// it at once. Technique: partition (named, handed in, neither, any).
    #[test]
    fn a_host_its_program_does_not_reach_is_refused_before_anything_is_sent() {
        let forecasts = Client::new(policy::FORECASTS);
        let refused = forecasts
            .get("https://elsewhere.invalid/?lat=1")
            .call(bound())
            .expect_err("not reached");
        assert!(matches!(refused, Failure::Unreached), "{refused:?}");
        assert_eq!(
            atomos_error::said(&refused),
            "the address names a host its program does not reach"
        );
        let (url, server) = answering(vec![answer("200 OK", "", "ok")]);
        let handed = Client::new(plain(policy::FORECASTS)).reaching(&url);
        let read = handed.get(&url).call(bound()).expect("answered").read();
        assert_eq!(read.expect("its body"), b"ok");
        server.join().expect("the server");
        let (url, server) = answering(vec![answer("200 OK", "", "ok")]);
        let any = Client::new(plain(policy::REGISTRY));
        assert_eq!(any.get(&url).call(bound()).expect("answered").status(), 200);
        server.join().expect("the server");
    }

    /// A host is compared as DNS compares it, without regard to case, and
    /// an IPv6 literal without its brackets; an address with no host
    /// names none. Technique: equivalence classes of an address's host.
    #[test]
    fn a_host_is_read_from_an_address_as_dns_compares_it() {
        assert_eq!(
            host_of("https://API.Met.No/x?y").as_deref(),
            Some("api.met.no")
        );
        assert_eq!(host_of("http://[::1]:8080/").as_deref(), Some("::1"));
        assert_eq!(host_of("/relative"), None);
        assert_eq!(host_of("no address at all"), None);
        assert_eq!(host_of("ftp://files.test/"), None);
        let device = super::Address::read("HTTPS://Scanner.Local/eSCL").expect("an address");
        assert_eq!(
            (device.scheme(), device.host(), device.port()),
            ("https", "scanner.local", 443)
        );
        assert_eq!(device.authority(), "scanner.local:443");
        let literal = super::Address::read("http://user@[FE80::1]:8080/x").expect("an address");
        assert_eq!((literal.host(), literal.port()), ("fe80::1", 8080));
        assert_eq!(literal.authority(), "[fe80::1]:8080");
        assert_eq!(
            super::Address::read("http://printer.test/").map(|plain| plain.port()),
            Some(80)
        );
        let named = Client::new(policy::FORECASTS);
        assert!(named.reaches("https://API.MET.NO/weatherapi"));
        let handed = Client::new(policy::FORECASTS).reaching("http://[::1]:8080/");
        assert!(handed.reaches("http://[::1]:9/"));
        assert!(!handed.reaches("http://[::2]:9/"));
        // An address whose host cannot be read is refused where the
        // policy names its hosts, before the library is asked to read it;
        // where it reaches any host, the request fails as an address none
        // is made to.
        assert!(!named.reaches("no address at all"));
        let refused = named
            .get("no address at all")
            .call(bound())
            .expect_err("no address");
        assert!(matches!(refused, Failure::Unreached), "{refused:?}");
        let any = Client::new(policy::REGISTRY);
        assert!(any.reaches("no address at all"));
        let unaddressed = any
            .get("no address at all")
            .call(bound())
            .expect_err("no address");
        assert_eq!(
            atomos_error::said(&unaddressed),
            "the address is none a request is made to"
        );
    }

    /// Every hop of a request is held to its policy, a redirect's as its
    /// first: a redirect from a host the client reaches to one it does not
    /// is refused before that host is looked up or connected to, said with
    /// both hosts; once the client is handed that host too, or under a
    /// policy that reaches any, the same redirect is followed. Technique:
    /// state transition (a redirect outside, the host handed, any host).
    /// Oracle: the failure's hosts, and the second server hearing the
    /// followed requests alone.
    #[test]
    fn a_redirect_to_a_host_the_program_does_not_reach_is_refused_naming_both() {
        // `127.0.0.1` and `localhost`: one machine, two hosts.
        let (target, followed) = answering(vec![
            answer("200 OK", "", "followed"),
            answer("200 OK", "", "followed"),
        ]);
        let elsewhere = format!(
            "{}/next",
            target
                .trim_end_matches('/')
                .replace("127.0.0.1", "localhost")
        );
        let redirect = || answer("302 Found", &format!("Location: {elsewhere}\r\n"), "");
        let (url, server) = answering(vec![redirect()]);
        let named = Client::new(plain(policy::LOCATION)).reaching(&url);
        let refused = named.get(&url).call(bound()).expect_err("not followed");
        assert!(
            matches!(
                &refused,
                Failure::RedirectedOutside { from, to } if from == "127.0.0.1" && to == "localhost"
            ),
            "{refused:?}"
        );
        assert_eq!(
            atomos_error::said(&refused),
            "127.0.0.1 redirected the request to localhost, a host its program does not reach"
        );
        server.join().expect("the server");
        let (url, server) = answering(vec![redirect()]);
        let handed = named.reaching(&elsewhere);
        let read = handed.get(&url).call(bound()).expect("followed").read();
        assert_eq!(read.expect("its body"), b"followed");
        server.join().expect("the server");
        let (url, server) = answering(vec![redirect()]);
        let any = Client::new(plain(policy::REGISTRY));
        let read = any.get(&url).call(bound()).expect("followed").read();
        assert_eq!(read.expect("its body"), b"followed");
        server.join().expect("the server");
        let heard = followed.join().expect("the server it was redirected to");
        assert!(
            heard
                .iter()
                .all(|request| request.starts_with("GET /next ")),
            "{heard:?}"
        );
    }

    /// A program asks over HTTPS alone unless its policy states why plain
    /// HTTP is safe: a plain address is refused before anything is sent.
    #[test]
    fn a_plain_address_is_refused_where_the_policy_asks_over_https_alone() {
        let (url, server) = answering(vec![answer("200 OK", "", "ok")]);
        let refused = Client::new(policy::LOCATION)
            .reaching(&url)
            .get(&url)
            .call(bound())
            .expect_err("plain");
        assert!(matches!(refused, Failure::Insecure), "{refused:?}");
        let asked = Client::new(plain(policy::LOCATION)).reaching(&url);
        assert_eq!(asked.get(&url).call(bound()).expect("asked").status(), 200);
        server.join().expect("the server");
    }

    /// Every status is an answer, read by the caller; a redirect is one
    /// where the policy follows none, and followed -- each address asked
    /// recorded -- where it follows them, refused past their number.
    /// Technique: partition (an error status, a redirect not followed, one
    /// followed, too many).
    #[test]
    fn every_status_is_an_answer_and_redirects_are_followed_as_the_policy_says() {
        let (url, server) = answering(vec![answer("404 Not Found", "", "none")]);
        let client = Client::new(plain(policy::FORECASTS)).reaching(&url);
        let answer_404 = client.get(&url).call(bound()).expect("an answer");
        assert_eq!(answer_404.status(), 404);
        assert_eq!(answer_404.read().expect("its body"), b"none");
        server.join().expect("the server");
        let (url, server) = answering(vec![answer("302 Found", "Location: /moved\r\n", "")]);
        let unfollowed = Client::new(plain(policy::FORECASTS))
            .reaching(&url)
            .get(&url)
            .call(bound())
            .expect("an answer");
        assert_eq!(unfollowed.status(), 302);
        assert_eq!(unfollowed.header("location"), Some("/moved"));
        server.join().expect("the server");
        let (url, server) = answering(vec![
            answer("302 Found", "Location: /moved\r\n", ""),
            answer("200 OK", "", "here"),
        ]);
        let followed = Client::new(plain(policy::LOCATION))
            .reaching(&url)
            .get(&url)
            .call(bound())
            .expect("an answer");
        assert_eq!(followed.redirects(), [url.clone(), format!("{url}moved")]);
        assert_eq!(followed.read().expect("its body"), b"here");
        let heard = server.join().expect("the server");
        assert!(heard[1].starts_with("GET /moved HTTP/1.1\r\n"), "{heard:?}");
        let moved = answer("302 Found", "Location: /again\r\n", "");
        let (url, server) = answering(vec![moved; 6]);
        let refused = Client::new(plain(policy::ARCHIVE))
            .get(&url)
            .call(bound())
            .expect_err("too many");
        assert!(matches!(refused, Failure::Redirected), "{refused:?}");
        assert_eq!(server.join().expect("the server").len(), 6);
    }

    /// A request's headers are sent as it states them, in place of the
    /// client's own -- the system's user agent otherwise; a body is sent
    /// whole, from bytes or as a reader gives it.
    #[test]
    fn a_request_sends_its_headers_and_its_body_as_it_states_them() {
        let (url, server) = answering(vec![
            answer("200 OK", "", ""),
            answer("200 OK", "", ""),
            answer("200 OK", "", ""),
            answer("200 OK", "", ""),
            answer("200 OK", "", ""),
        ]);
        let client = Client::new(plain(policy::REGISTRY));
        client.get(&url).call(bound()).expect("asked");
        client
            .post(&url)
            .header("User-Agent", "atomos-test/1")
            .header("Content-Type", "text/plain")
            .send(b"bytes", bound())
            .expect("sent");
        client
            .post(&url)
            .send_from(&mut &b"read"[..], bound())
            .expect("sent as read");
        client
            .put(&url)
            .send(b"over", bound())
            .expect("written over");
        client
            .put(&url)
            .send_from(&mut &b"over as read"[..], bound())
            .expect("written over as read");
        let heard = server.join().expect("the server");
        assert!(
            heard[0].contains(&format!("\r\nuser-agent: {}\r\n", crate::USER_AGENT)),
            "{heard:?}"
        );
        assert!(heard[1].starts_with("POST / HTTP/1.1\r\n"), "{heard:?}");
        assert!(
            heard[1].contains("\r\nuser-agent: atomos-test/1\r\n"),
            "{heard:?}"
        );
        assert!(!heard[1].contains(crate::USER_AGENT), "{heard:?}");
        assert!(
            heard[1].contains("\r\ncontent-type: text/plain\r\n"),
            "{heard:?}"
        );
        assert!(heard[1].ends_with("\r\n\r\nbytes"), "{heard:?}");
        assert!(heard[2].contains("transfer-encoding: chunked"), "{heard:?}");
        assert!(heard[2].contains("\r\n4\r\nread\r\n"), "{heard:?}");
        assert!(heard[3].starts_with("PUT / HTTP/1.1\r\n"), "{heard:?}");
        assert!(heard[3].ends_with("\r\n\r\nover"), "{heard:?}");
        assert!(heard[4].starts_with("PUT / HTTP/1.1\r\n"), "{heard:?}");
        assert!(heard[4].contains("\r\nc\r\nover as read\r\n"), "{heard:?}");
    }

    /// The whole of a request ends at its deadline -- the one it states,
    /// in place of its policy's -- and so does each step it states: a
    /// server that never answers is given up on, the step said.
    #[test]
    fn a_request_ends_at_the_deadline_and_the_steps_it_states() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let url = format!(
            "http://127.0.0.1:{}/",
            listener.local_addr().expect("its address").port()
        );
        let client = Client::new(plain(policy::REGISTRY));
        // The listener's backlog takes the connection; nobody answers.
        let whole = client
            .get(&url)
            .steps(Steps::NONE)
            .within(Duration::from_millis(200))
            .call(bound())
            .expect_err("never answered");
        assert!(matches!(whole, Failure::Late(Step::Whole)), "{whole:?}");
        let answer = client
            .get(&url)
            .steps(Steps {
                answer: Some(Duration::from_millis(200)),
                ..Steps::NONE
            })
            .call(bound())
            .expect_err("never answered");
        assert!(matches!(answer, Failure::Late(Step::Answer)), "{answer:?}");
        assert_eq!(
            atomos_error::said(&answer),
            "the step `receive response` took longer than it was given"
        );
        drop(listener);
    }

    /// A client that connects to one address asks it whatever host an
    /// address names, as curl's `--connect-to`, the address's own host in
    /// its `Host`.
    #[test]
    fn a_client_connecting_to_an_address_asks_it_for_every_host() {
        let (url, server) = answering(vec![answer("200 OK", "", "")]);
        let address: SocketAddr = url
            .trim_start_matches("http://")
            .trim_end_matches('/')
            .parse()
            .expect("the server's address");
        let client = Client::connecting_to(plain(policy::SCANNER), address);
        client
            .get("http://scanner.invalid/eSCL")
            .call(bound())
            .expect("asked");
        let heard = server.join().expect("the server");
        assert!(
            heard[0].contains("\r\nhost: scanner.invalid\r\n"),
            "{heard:?}"
        );
    }

    /// A request is said by its method and its times alone, never its
    /// address or headers, which may carry a secret (§6); a client by its
    /// policy and the hosts handed in.
    #[test]
    fn a_request_says_nothing_it_carries() {
        let client = Client::new(policy::DYNDNS).reaching("https://provider.test/");
        let request = client
            .get("https://provider.test/?token=s3cr3t")
            .header("Authorization", "Basic s3cr3t");
        let said = format!("{request:?}");
        assert!(said.starts_with("Request { method: Get"), "{said}");
        assert!(!said.contains("s3cr3t"), "{said}");
        assert!(format!("{client:?}").contains("\"provider.test\""));
        assert_eq!(client.policy, policy::DYNDNS);
        // An address with no host hands none.
        let none = Client::new(policy::DYNDNS).reaching("no address at all");
        assert!(none.reached.handed().is_empty(), "{none:?}");
    }

    /// What each policy of the register states is what its client's agent
    /// is configured with: the deadline and the steps' times, HTTPS alone
    /// unless a reason is stated, the redirects followed and recorded, the
    /// addresses' family, every status an answer, and no connection kept
    /// where the policy keeps none -- a proxied client's neither. Technique:
    /// the whole of the table, each policy kept by a proxied client too.
    /// Oracle: the agent's configuration, read back.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "reads back the configuration atomos-https finishes for a policy (CONTRIBUTING.md §5d rule 38)"
    )]
    fn every_policy_s_statements_are_its_agent_s_configuration() {
        for policy in policy::ALL {
            let program = policy.program();
            let steps = policy.step_times();
            for (config, kept) in [
                (configuration(policy).build(), 0),
                (keeping(policy, 4).build(), 4),
            ] {
                let timeouts = config.timeouts();
                assert_eq!(
                    (
                        timeouts.global,
                        timeouts.resolve,
                        timeouts.connect,
                        timeouts.send_request,
                        timeouts.send_body,
                        timeouts.recv_response,
                    ),
                    (
                        Some(policy.deadline()),
                        steps.resolve,
                        steps.connect,
                        steps.send,
                        steps.send_body,
                        steps.answer,
                    ),
                    "{program}"
                );
                assert_eq!(
                    config.https_only(),
                    policy.scheme() == Scheme::Https,
                    "{program}"
                );
                assert_eq!(config.max_redirects(), policy.redirects(), "{program}");
                assert!(config.save_redirect_history(), "{program}");
                assert!(!config.http_status_as_error(), "{program}");
                assert_eq!(
                    config.ip_family(),
                    match policy.family() {
                        Family::Any => ureq::config::IpFamily::Any,
                        Family::V4 => ureq::config::IpFamily::Ipv4Only,
                    },
                    "{program}"
                );
                if matches!(policy.idle(), Idle::Closed(_)) {
                    assert_eq!(
                        (
                            config.max_idle_connections(),
                            config.max_idle_connections_per_host()
                        ),
                        (0, 0),
                        "{program}"
                    );
                } else if kept > 0 {
                    assert_eq!(
                        (
                            config.max_idle_connections(),
                            config.max_idle_connections_per_host()
                        ),
                        (kept * 8, kept),
                        "{program}"
                    );
                } else {
                    assert!(config.max_idle_connections_per_host() > 0, "{program}");
                }
            }
        }
    }

    /// A resolver that counts how often it is asked.
    #[derive(Debug, Default)]
    struct Counted(AtomicU32);

    impl Resolver for Counted {
        #[expect(
            clippy::disallowed_types,
            reason = "ureq's Resolver is handed the agent's configuration, which it reads and never makes an agent (CONTRIBUTING.md §5d rule 38)"
        )]
        fn resolve(
            &self,
            _: &ureq::http::Uri,
            _: &ureq::config::Config,
            _: NextTimeout,
        ) -> Result<ResolvedSocketAddrs, ureq::Error> {
            self.0.fetch_add(1, Ordering::SeqCst);
            let mut addresses = self.empty();
            addresses.push(SocketAddr::from(([127, 0, 0, 1], 9)));
            Ok(addresses)
        }
    }

    /// A policy that remembers its lookups asks the resolver once for each
    /// scheme, host and port, however often it is asked of them; one that
    /// does not asks it each time. Technique: partition (one host, another
    /// port, another host; a policy that remembers, one that does not).
    #[test]
    #[expect(
        clippy::disallowed_types,
        reason = "a test of a resolver, handed a configuration as the agent hands it (CONTRIBUTING.md §5d rule 38)"
    )]
    fn a_remembering_lookup_asks_once_for_each_host_and_port() {
        let config = ureq::config::Config::default();
        let timeout = NextTimeout {
            after: ureq::unversioned::transport::time::Duration::NotHappening,
            reason: ureq::Timeout::Resolve,
        };
        let remembering = Remembering {
            asked: Counted::default(),
            known: std::sync::Mutex::default(),
        };
        for address in [
            "https://registry.test/v2/",
            "https://registry.test/v2/library",
            "https://registry.test:8443/v2/",
            "https://other.test/",
            "https://registry.test/token",
        ] {
            let uri: ureq::http::Uri = address.parse().expect("an address");
            remembering
                .resolve(&uri, &config, timeout)
                .expect("resolved");
        }
        assert_eq!(remembering.asked.0.load(Ordering::SeqCst), 3);
        assert!(matches!(
            Lookup::of(&policy::REGISTRY),
            Lookup::Remembered(_)
        ));
        assert!(matches!(Lookup::of(&policy::FEEDS), Lookup::Each(_)));
    }

    /// Requirement: a build's fetch -- the registry's and the archive's
    /// policy, a plain mirror's too -- refused for what its server offered
    /// is told where the machine that builds declares the exception, never
    /// the project built's file; any other program's is told the project's
    /// file (ruling 2 of 2026-12-28 on D-20261227-2253-12). Technique: an
    /// agent of each policy's reach, the machine's store, asking a server
    /// that speaks TLS 1.2 alone -- refused at its version, before its
    /// certificate is read. Oracle: the refusal's words.
    #[test]
    fn a_build_s_fetch_is_refused_with_the_place_of_the_machine_that_builds() {
        let temporary = directory("building");
        let at = temporary.path();
        certificates(at, "registry.test");
        let server = Server::started(at, &["-tls1_2"]);
        for (policy, building) in [
            (REGISTRY, true),
            (ARCHIVE, true),
            (PLAIN_MIRROR, true),
            (FEEDS, false),
        ] {
            assert_eq!(
                policy.need() == Some(Need::Build),
                building,
                "{}",
                policy.asks()
            );
            let why = crate::agent_resolving(config(), Loopback, Reached::of(&policy))
                .get(&format!("https://registry.test:{}/", server.port))
                .call()
                .map(|_| ())
                .map_err(|error| atomos_error::said(&error))
                .expect_err("refused");
            assert_eq!(
                why.contains(
                    "A build fetches as the machine it runs on, which agrees nothing older with \
                     it but by a declared exception named for it there -- the line `server \
                     registry.test tls_1_2` in its /etc/atomos/cryptographic-exceptions"
                ),
                building,
                "{why}"
            );
            assert_eq!(why.contains("the project's file"), !building, "{why}");
        }
    }
}
