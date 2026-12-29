// SPDX-License-Identifier: Apache-2.0

//! The one client's requests: a [`Client`] made for a program's
//! [`Policy`], its [`Request`]s made of an address, headers and -- for a
//! request that carries one -- a body, and each answered as an
//! [`Answer`] whose body is read within the [`Bound`] the request states.

use std::fmt;
use std::io::{self, Read};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use atomos_http::coding::{self, Accepted, Coding};
use atomos_http::{Hostless, Scheme as Speech, Target};
use atomos_uri::Reference;

use crate::agent::{Agent, Connect, Outgoing, Pool, Sending, Times, Way};
use crate::policy::{Policy, Reach, Steps};
use crate::{Answer, Bound, Failure, Links};

/// A program's client: its [`Policy`], and the hosts the configuration
/// handed it ([`Client::reaching`]). A clone shares its connections and
/// the hosts handed to it.
#[derive(Clone)]
pub struct Client {
    pub(crate) agent: Arc<Agent>,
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
    /// A client of `policy` whose connections `connector` makes -- over
    /// the network, `atomos-https`'s -- keeping up to `per_host`
    /// connections to one host between requests, eight times as many in
    /// all, where its policy keeps any ([`crate::policy::Idle::Kept`]), or
    /// as many as the driver keeps where it says none.
    #[must_use]
    pub fn connecting(
        policy: Policy,
        connector: Box<dyn Connect>,
        per_host: Option<usize>,
    ) -> Self {
        let reached = Reached::of(&policy);
        let pool = Pool::of(&policy, per_host);
        let agent = Agent::new(&policy, Way::Connector(connector), pool, reached.clone());
        Self::of(policy, agent, reached)
    }

    /// A client whose requests go over `links`, one exchange a link -- a
    /// device's interfaces of IPP over USB (decision 0305): `http://localhost`
    /// its one address.
    #[must_use]
    pub fn over(policy: Policy, links: Arc<Links>) -> Self {
        let reached = Reached::of(&policy);
        let agent = Agent::new(&policy, Way::Links(links), Pool::new(0, 0), reached.clone());
        Self::of(policy, agent, reached)
    }

    fn of(policy: Policy, agent: Agent, reached: Reached) -> Self {
        Self {
            agent: Arc::new(agent),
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

    /// A `PATCH` of `address`: its body a change to what the address holds,
    /// in the form its content type names (RFC 5789).
    #[must_use]
    pub fn patch(&self, address: &str) -> Request<'_, Bodied> {
        self.request(Bodied::Patch, address)
    }

    fn request<M>(&self, method: M, address: &str) -> Request<'_, M> {
        Request {
            client: self,
            method,
            address: address.to_owned(),
            headers: Vec::new(),
            steps: None,
            whole: None,
            accepted: None,
            stop: None,
        }
    }
}

/// The hosts a client reaches: those its policy names and those handed to
/// it ([`Client::reaching`]) -- or any, where its policy reaches any host.
/// Shared by the client, its clones and its agent, which holds every hop of
/// a request to them, a redirect's included, before its name is looked up.
#[derive(Debug, Clone)]
pub(crate) struct Reached {
    named: Option<&'static [&'static str]>,
    handed: Arc<RwLock<Vec<String>>>,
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
        }
    }

    /// Whether `host`, in lower case and without an IPv6 literal's
    /// brackets, is one of them.
    pub(crate) fn holds(&self, host: &str) -> bool {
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

/// The host `address` names, in lower case and without an IPv6 literal's
/// brackets: none where it is no address with a host.
fn host_of(address: &str) -> Option<String> {
    Address::read(address).ok().map(|address| address.host)
}

/// An address a request is made to, read as the client reads it: an
/// absolute `http` or `https` address, its authority read by atomos-http's
/// one reader of an authority ([`atomos_http::Authority`]) -- its host in
/// lower case without a trailing dot, an IPv4 address only as four
/// decimal numbers, no user information (RFC 9110 section 4.2.4) -- its
/// fragment, which is never sent, left out. The one reader of an address's
/// parts for every caller of the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    secure: bool,
    host: String,
    port: u16,
    /// Its host and port as `Host` names them: the port where it is not
    /// the scheme's own, an IPv6 address in brackets.
    field: String,
    /// Its path and query, `/` where it has neither: its request target.
    target: String,
}

impl Address {
    /// The address `text` is, where it is an absolute one with a scheme of
    /// HTTP's and a host: read as a URI reference by atomos-uri's one
    /// reader ([`Reference`], RFC 3986), and its scheme and authority by
    /// atomos-http's ([`Target`]).
    ///
    /// # Errors
    ///
    /// [`Unaddressed`]: a text outside RFC 3986's grammar, by its
    /// component and byte; one of another scheme or none; an authority
    /// that is no host and port a request is made to.
    pub fn read(text: &str) -> Result<Self, Unaddressed> {
        Reference::read(text).map_err(Unaddressed::Unread)?;
        let text = text.split('#').next().unwrap_or(text);
        let Target::Absolute {
            scheme,
            authority,
            path,
        } = Target::read("GET", text).map_err(|hostless| match hostless {
            Hostless::Userinfo | Hostless::Empty | Hostless::Malformed(_) => {
                Unaddressed::Authority(hostless)
            }
            Hostless::Missing | Hostless::Repeated | Hostless::Form => Unaddressed::Scheme,
        })?
        else {
            return Err(Unaddressed::Scheme);
        };
        let target = match &text[path..] {
            "" => "/".to_owned(),
            query if query.starts_with('?') => format!("/{query}"),
            path => path.to_owned(),
        };
        let host = authority.host().bare();
        Ok(Self {
            secure: scheme == Speech::Https,
            port: authority.port().unwrap_or(scheme.port()),
            field: authority.to_string(),
            host,
            target,
        })
    }

    /// Its scheme, `https` or `http`.
    #[must_use]
    pub fn scheme(&self) -> &str {
        if self.secure { "https" } else { "http" }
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

    /// Its host and port, an IPv6 address in brackets (RFC 9110 section
    /// 7.2), the port written whatever it is: a tunnel's target.
    #[must_use]
    pub fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Its host and port as `Host` names them.
    pub(crate) fn host_field(&self) -> &str {
        &self.field
    }

    /// Its path and query: what a request to it asks for.
    pub(crate) fn target(&self) -> &str {
        &self.target
    }

    /// Its scheme and authority, `http://host[:port]`, as a request to a
    /// forward proxy names its origin (RFC 9112 section 3.2.2).
    pub(crate) fn origin(&self) -> String {
        format!("{}://{}", self.scheme(), self.field)
    }

    /// Where a connection to it is kept between requests.
    pub(crate) fn key(&self) -> crate::agent::Key {
        (self.secure, self.host.clone(), self.port)
    }

    /// The address a redirect's `location` leads to from it: the reference
    /// read and resolved against this address as its base by atomos-uri's
    /// one reader of references ([`atomos_uri::Reference`], RFC 3986
    /// sections 4.1 and 5.2) -- an absolute address, a network path
    /// (`//host/path`), an absolute path, a query, a relative path merged
    /// with its directory, every one's dot segments removed, or none, its
    /// own address again -- and read as an address.
    ///
    /// # Errors
    ///
    /// [`Unaddressed`]: a reference outside RFC 3986's grammar, by its
    /// component and byte, or an address of a scheme other than HTTP's or
    /// of no host and port a request is made to.
    pub(crate) fn resolve(&self, location: &str) -> Result<Self, Unaddressed> {
        let base = Reference::read(&self.to_string()).map_err(Unaddressed::Unread)?;
        let reference = Reference::read(location).map_err(Unaddressed::Unread)?;
        // A base with a scheme resolves every reference (RFC 3986 section
        // 5.2.2): none is a base of no address's.
        let resolved = base.resolve(&reference).ok_or(Unaddressed::Scheme)?;
        Self::read(&resolved.to_string())
    }
}

impl fmt::Display for Address {
    /// It as an absolute address: its scheme, authority and target.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}{}", self.origin(), self.target)
    }
}

/// Why a text is no address a request is made to ([`Address::read`]):
/// said by a component and a byte's place, or by what it names, never by
/// the text, which may carry a secret (§6).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unaddressed {
    /// It is outside RFC 3986's grammar: atomos-uri's refusal, which names
    /// the component and the byte.
    #[error(transparent)]
    Unread(atomos_uri::Error),
    /// It is no absolute address of HTTP's schemes, `http` or `https`.
    #[error("it is no absolute http or https address")]
    Scheme,
    /// Its authority is no host and port a request is made to: atomos-http's
    /// refusal -- user information, or no host and port -- beneath.
    #[error("its authority is none a request is made to")]
    Authority(#[source] Hostless),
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

impl Bodiless {
    /// The method's name.
    const fn word(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Delete => "DELETE",
        }
    }
}

/// The method of a request that carries one, made by [`Request::send`] or
/// [`Request::send_from`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bodied {
    /// `POST`.
    Post,
    /// `PUT`.
    Put,
    /// `PATCH`.
    Patch,
}

impl Bodied {
    /// The method as a request line writes it.
    const fn word(self) -> &'static str {
        match self {
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
        }
    }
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
    accepted: Option<Accepted>,
    stop: Option<Arc<AtomicBool>>,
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
            .field("accepted", &self.accepted)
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

    /// This request taking its answer coded in any of the codings
    /// `accepted` names, as it says in its `Accept-Encoding` (RFC 9110
    /// section 12.5.3, [`Accepted::field`]): the answer's body is decoded as
    /// it is read, by its `Content-Encoding` and the decoder `accepted`
    /// holds for it, within the request's [`Bound`] -- what it arrives as
    /// and what it decodes to alike -- and an answer in another coding, or
    /// coded twice over, is refused ([`crate::Unread::Coding`]);
    /// [`Accepted::identity`] refuses every coded answer. A request that
    /// accepts none takes its answer's body as it came, whatever its
    /// `Content-Encoding` says.
    #[must_use]
    pub fn accepting(mut self, accepted: Accepted) -> Self {
        self.headers
            .push((coding::ACCEPT_ENCODING.to_owned(), accepted.field()));
        self.accepted = Some(accepted);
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

    /// The same, ended once `stop` is set -- heard within each step, its
    /// connection, TLS's handshake, its sending, its answer and its body's
    /// reads, as [`Failure::Stopped`] -- whatever was left of its time: a
    /// job asked to end ends its request at once.
    #[must_use]
    pub fn until(mut self, stop: Arc<AtomicBool>) -> Self {
        self.stop = Some(stop);
        self
    }

    /// When its steps end, from now.
    fn times(&self) -> Times {
        let policy = self.client.policy;
        Times::new(
            self.whole.unwrap_or(policy.deadline()),
            self.steps.unwrap_or(policy.step_times()),
        )
        .heeding(self.stop.clone())
    }

    /// Its address, read, where its host is one its policy reaches.
    ///
    /// # Errors
    ///
    /// [`Failure::Unaddressed`] where its address is none a request is
    /// made to; [`Failure::Unreached`] where its host is none its program
    /// reaches.
    fn reached(&self) -> Result<Address, Failure> {
        let address = Address::read(&self.address).map_err(Failure::Unaddressed)?;
        if !self.client.reached.holds(address.host()) {
            return Err(Failure::Unreached {
                host: address.host().to_owned(),
            });
        }
        Ok(address)
    }

    /// It made with the method `method` and `body`, its answer's body to
    /// be read within `bound`: its address read, and its host held to
    /// those its policy reaches, before anything is sent.
    fn made(
        self,
        method: &'static str,
        body: Sending<'_>,
        bound: Bound,
    ) -> Result<Answer, Failure> {
        let address = self.reached()?;
        let times = self.times();
        let accepted = self.accepted;
        self.client
            .agent
            .run(
                Outgoing {
                    method,
                    address,
                    asked: self.address,
                    fields: self.headers,
                    body,
                },
                &times,
                bound,
            )
            .map(|answer| answer.accepting(accepted))
    }
}

impl Request<'_, Bodiless> {
    /// The request made, its answer's body to be read within `bound`.
    ///
    /// # Errors
    ///
    /// [`Failure`], where no answer came: its address none a request is
    /// made to ([`Failure::Unaddressed`], by [`Unaddressed`]'s reason), its
    /// host none its program reaches ([`Failure::Unreached`]), nor one a
    /// redirect led to ([`Failure::RedirectedOutside`]), a step that took
    /// too long, a connection or TLS that failed, an answer that is no
    /// HTTP/1.1.
    pub fn call(self, bound: Bound) -> Result<Answer, Failure> {
        let method = self.method.word();
        self.made(method, Sending::Nothing, bound)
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
        let method = self.method.word();
        self.made(method, Sending::Bytes(body), bound)
    }

    /// The request made with `body` coded by `method` -- an encoder's
    /// method HTTP carries, at the level the caller chose, by atomos's one
    /// encoder ([`atomos_http::coding::encoded`]) -- its `Content-Encoding`
    /// saying so. Its answer's body is read within `bound`.
    ///
    /// # Errors
    ///
    /// As [`Request::call`]; and [`Failure::Uncoded`] where the encoder
    /// could not code it.
    pub fn send_coded<C>(mut self, body: &[u8], method: C, bound: Bound) -> Result<Answer, Failure>
    where
        C: atomos_archive_encoder::Method,
        Coding: From<C>,
    {
        self.reached()?;
        let sent = coded(coding::encoded(method, body))?;
        self.headers.push((
            coding::CONTENT_ENCODING.to_owned(),
            Coding::from(method).word().to_owned(),
        ));
        self.send(&sent, bound)
    }

    /// The request made with the body `body` reads, sent as it is read --
    /// in chunks, its length unknown until it ends: a print job's
    /// document.
    ///
    /// # Errors
    ///
    /// As [`Request::call`]; a failed read of `body` is
    /// [`Failure::BodyUnread`].
    pub fn send_from(self, body: &mut impl Read, bound: Bound) -> Result<Answer, Failure> {
        let method = self.method.word();
        self.made(method, Sending::Reader(body), bound)
    }
}

/// The body the encoder wrote, or [`Failure::Uncoded`] with the encoder's
/// error where it could not code it -- which an encoder writing into memory
/// meets only where its library fails, and which no request then sends.
fn coded(written: Result<Vec<u8>, io::Error>) -> Result<Vec<u8>, Failure> {
    written.map_err(Failure::Uncoded)
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::thread::JoinHandle;
    use std::time::Duration;

    use atomos_testkit::timeout::Timeout;

    use super::{Address, Client, Unaddressed, coded, host_of};
    use crate::policy::{self, Idle, Scheme, Steps};
    use crate::{Bound, Failure, Step};

    /// A bound every answer of these tests is read within.
    fn bound() -> Bound {
        Bound::new(1 << 10, Timeout::Answer.duration())
    }

    /// A server of plain HTTP on the loopback that answers one connection
    /// for each of `answers`, in turn, with it: its address, and each
    /// request's head and body as it heard them.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn answering(answers: Vec<String>) -> (String, JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let server = std::thread::spawn(move || {
            let mut heard = Vec::new();
            for answer in answers {
                let (stream, _) = listener.accept().expect("a connection");
                let mut stream = crate::tests::served(stream);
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

    /// The host and port of `url`, a test's server's address, as a
    /// failure names them.
    fn authority(url: &str) -> String {
        Address::read(url).expect("an address").authority()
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

    /// A request to a host its program's policy names nowhere, and no
    /// configuration handed in, is refused before anything is sent -- no
    /// name looked up, no connection made (`.invalid` resolves nowhere);
    /// handed in, the host is asked; a policy that reaches any host asks
    /// it at once. Technique: partition (named, handed in, neither, any).
    #[test]
    fn a_host_its_program_does_not_reach_is_refused_before_anything_is_sent() {
        let forecasts = crate::tests::client(policy::FORECASTS);
        let refused = forecasts
            .get("https://elsewhere.invalid/?lat=1")
            .call(bound())
            .expect_err("not reached");
        assert_eq!(
            atomos_error::said(&refused),
            "the address names elsewhere.invalid, a host its program does not reach"
        );
        let (url, server) = answering(vec![answer("200 OK", "", "ok")]);
        let handed = crate::tests::client(plain(policy::FORECASTS)).reaching(&url);
        let read = handed.get(&url).call(bound()).expect("answered").read();
        assert_eq!(read.expect("its body"), b"ok");
        server.join().expect("the server");
        let (url, server) = answering(vec![answer("200 OK", "", "ok")]);
        let any = crate::tests::client(plain(policy::REGISTRY));
        assert_eq!(any.get(&url).call(bound()).expect("answered").status(), 200);
        server.join().expect("the server");
    }

    /// A body the encoder wrote is sent as it wrote it; one it could not
    /// code -- its library failing, which no test can make it do -- is
    /// refused before anything is sent, the encoder's error its cause.
    /// Technique: fault-injection of the encoder's result.
    #[test]
    fn a_body_the_encoder_could_not_code_is_sent_by_no_request() {
        assert_eq!(coded(Ok(vec![1, 2])).ok(), Some(vec![1, 2]));
        let refused = coded(Err(std::io::Error::other("the library failed")));
        assert!(matches!(refused, Err(Failure::Uncoded(_))));
        assert_eq!(
            refused
                .as_ref()
                .err()
                .and_then(std::error::Error::source)
                .map(ToString::to_string)
                .as_deref(),
            Some("the library failed")
        );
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
        // User information is refused (RFC 9110 section 4.2.4): one host
        // shown to a reader, another asked.
        assert_eq!(
            super::Address::read("http://user@printer.test/"),
            Err(Unaddressed::Authority(atomos_http::Hostless::Userinfo))
        );
        let literal = super::Address::read("http://[FE80::1]:8080/x#part").expect("an address");
        assert_eq!(literal.target(), "/x");
        assert_eq!((literal.host(), literal.port()), ("fe80::1", 8080));
        assert_eq!(literal.authority(), "[fe80::1]:8080");
        assert_eq!(
            super::Address::read("http://printer.test/").map(|plain| plain.port()),
            Ok(80)
        );
        let handed = crate::tests::client(plain(policy::FORECASTS)).reaching("http://[::1]:8080/");
        assert!(handed.reached.holds("::1"));
        assert!(!handed.reached.holds("::2"));
        assert!(
            crate::tests::client(policy::FORECASTS)
                .reached
                .holds("API.MET.NO")
        );
    }

    /// An address is read before its host is held to the policy: one that
    /// does not read is refused as no address, whatever hosts its policy
    /// reaches, by why -- atomos-uri's refusal by its component and byte,
    /// another scheme, an authority that is no host and port --, never by
    /// the address itself. Technique: partition of the refusals, under a
    /// policy that names its hosts and one that reaches any. Oracle: the
    /// sentences, written out; RFC 3986's grammar for the byte.
    #[test]
    fn an_address_that_does_not_read_is_refused_by_why() {
        for (address, why) in [
            (
                "http://[::1/x",
                "the IPv6 literal has no closing `]`, at byte 11",
            ),
            ("/relative", "it is no absolute http or https address"),
            (
                "ftp://files.test/",
                "it is no absolute http or https address",
            ),
            (
                "http://user@printer.test/",
                "its authority is none a request is made to: the authority holds user \
                 information, which RFC 9110 section 4.2.4 refuses",
            ),
            (
                "http://printer.test:99999/",
                "the port \"99999\" is no number from 0 to 65535, at byte 20",
            ),
        ] {
            for policy in [policy::FORECASTS, policy::REGISTRY] {
                let refused = crate::tests::client(policy)
                    .get(address)
                    .call(bound())
                    .expect_err("no address");
                assert_eq!(
                    atomos_error::said(&refused),
                    format!("the address is none a request is made to: {why}"),
                    "{address}"
                );
            }
        }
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
        let named = crate::tests::client(plain(policy::LOCATION)).reaching(&url);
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
        let any = crate::tests::client(plain(policy::REGISTRY));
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
        let refused = crate::tests::client(policy::LOCATION)
            .reaching(&url)
            .get(&url)
            .call(bound())
            .expect_err("plain");
        assert_eq!(
            atomos_error::said(&refused),
            "the address of 127.0.0.1 is a plain HTTP one, and the request is made over HTTPS alone"
        );
        let asked = crate::tests::client(plain(policy::LOCATION)).reaching(&url);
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
        let client = crate::tests::client(plain(policy::FORECASTS)).reaching(&url);
        let answer_404 = client.get(&url).call(bound()).expect("an answer");
        assert_eq!(answer_404.status(), 404);
        assert_eq!(answer_404.read().expect("its body"), b"none");
        server.join().expect("the server");
        let (url, server) = answering(vec![answer("302 Found", "Location: /moved\r\n", "")]);
        let unfollowed = crate::tests::client(plain(policy::FORECASTS))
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
        let followed = crate::tests::client(plain(policy::LOCATION))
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
        let refused = crate::tests::client(plain(policy::ARCHIVE))
            .get(&url)
            .call(bound())
            .expect_err("too many");
        assert_eq!(
            atomos_error::said(&refused),
            format!(
                "{} redirected the request once more after 5 redirects, the most its program \
                 follows",
                authority(&url)
            )
        );
        assert_eq!(server.join().expect("the server").len(), 6);
    }

    /// A request's headers are sent as it states them, in place of the
    /// client's own -- the system's user agent otherwise; a body is sent
    /// whole, from bytes or as a reader gives it, by `POST`, `PUT` and `PATCH` alike.
    #[test]
    fn a_request_sends_its_headers_and_its_body_as_it_states_them() {
        let (url, server) = answering(vec![
            answer("200 OK", "", ""),
            answer("200 OK", "", ""),
            answer("200 OK", "", ""),
            answer("200 OK", "", ""),
            answer("200 OK", "", ""),
            answer("200 OK", "", ""),
        ]);
        let client = crate::tests::client(plain(policy::REGISTRY));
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
        client
            .patch(&url)
            .header("Content-Type", "application/merge-patch+json")
            .send(b"{}", bound())
            .expect("changed");
        let heard = server.join().expect("the server");
        let heard: Vec<String> = heard.iter().map(|head| head.to_ascii_lowercase()).collect();
        assert!(
            heard[0].contains(&format!("\r\nuser-agent: {}\r\n", crate::USER_AGENT)),
            "{heard:?}"
        );
        assert!(heard[1].starts_with("post / http/1.1\r\n"), "{heard:?}");
        assert!(
            heard[1].contains("\r\nuser-agent: atomos-test/1\r\n"),
            "{heard:?}"
        );
        assert!(!heard[1].contains(crate::USER_AGENT), "{heard:?}");
        assert!(
            heard[1].contains("\r\ncontent-type: text/plain\r\n"),
            "{heard:?}"
        );
        assert!(heard[1].contains("\r\ncontent-length: 5\r\n"), "{heard:?}");
        assert!(heard[1].ends_with("\r\n\r\nbytes"), "{heard:?}");
        assert!(heard[2].contains("transfer-encoding: chunked"), "{heard:?}");
        assert!(heard[2].contains("\r\n4\r\nread\r\n"), "{heard:?}");
        assert!(heard[3].starts_with("put / http/1.1\r\n"), "{heard:?}");
        assert!(heard[3].ends_with("\r\n\r\nover"), "{heard:?}");
        assert!(heard[4].starts_with("put / http/1.1\r\n"), "{heard:?}");
        assert!(heard[4].contains("\r\nc\r\nover as read\r\n"), "{heard:?}");
        assert!(heard[5].starts_with("patch / http/1.1\r\n"), "{heard:?}");
        assert!(
            heard[5].contains("\r\ncontent-type: application/merge-patch+json\r\n"),
            "{heard:?}"
        );
        assert!(heard[5].ends_with("\r\n\r\n{}"), "{heard:?}");
        // A header the client's machine writes itself is refused, never
        // sent beside the machine's own.
        let (url, server) = answering(vec![]);
        let refused = client
            .post(&url)
            .header("Content-Length", "1")
            .send(b"bytes", bound())
            .expect_err("refused");
        assert_eq!(
            atomos_error::said(&refused),
            format!(
                "the request to {} is none HTTP/1.1 writes: the field Content-Length frames the \
                 message or rules its connection, and the machine that sends it writes it",
                authority(&url)
            )
        );
        let refused = client
            .get(&url)
            .header("Bad Name", "x")
            .call(bound())
            .expect_err("refused");
        assert_eq!(
            atomos_error::said(&refused),
            format!(
                "the request to {} is none HTTP/1.1 writes: a field's name is a token (RFC 9110 \
                 section 5.1)",
                authority(&url)
            )
        );
        drop(server);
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
        let client = crate::tests::client(plain(policy::REGISTRY));
        // The listener's backlog takes the connection; nobody answers.
        let whole = client
            .get(&url)
            .steps(Steps::NONE)
            .within(Duration::from_millis(200))
            .call(bound())
            .expect_err("never answered");
        assert_eq!(
            atomos_error::said(&whole),
            format!(
                "{} had not begun its answer within 200 ms, the time the whole request is given",
                authority(&url)
            )
        );
        let answer = client
            .get(&url)
            .steps(Steps {
                answer: Some(Duration::from_millis(200)),
                ..Steps::NONE
            })
            .call(bound())
            .expect_err("never answered");
        assert!(
            matches!(&answer, Failure::Late(late) if late.step == Step::Answer),
            "{answer:?}"
        );
        assert_eq!(
            atomos_error::said(&answer),
            format!("{} had not begun its answer within 200 ms", authority(&url))
        );
        drop(listener);
    }

    /// A request is said by its method and its times alone, never its
    /// address or headers, which may carry a secret (§6); a client by its
    /// policy and the hosts handed in.
    #[test]
    fn a_request_says_nothing_it_carries() {
        let client = crate::tests::client(policy::DYNDNS).reaching("https://provider.test/");
        let request = client
            .get("https://provider.test/?token=s3cr3t")
            .header("Authorization", "Basic s3cr3t");
        let said = format!("{request:?}");
        assert!(said.starts_with("Request { method: Get"), "{said}");
        assert!(!said.contains("s3cr3t"), "{said}");
        assert!(format!("{client:?}").contains("\"provider.test\""));
        assert_eq!(client.policy, policy::DYNDNS);
        // An address with no host hands none.
        let none = crate::tests::client(policy::DYNDNS).reaching("no address at all");
        assert!(none.reached.handed().is_empty(), "{none:?}");
    }

    /// What each policy of the register states is what its client's agent
    /// holds: HTTPS alone unless a reason is stated, the redirects it
    /// follows, and no connection kept where the policy keeps none -- a
    /// client told how many to keep neither, which keeps as many as it is
    /// told otherwise. Technique: the whole of the table, each policy kept
    /// by a client told too. Oracle: the agent, read back.
    #[test]
    fn every_policy_s_statements_are_its_agent_s() {
        for policy in policy::ALL {
            let program = policy.program();
            for (client, kept) in [
                (crate::tests::client(*policy), None),
                (
                    Client::connecting(*policy, Box::new(crate::tests::Loopback), Some(4)),
                    Some(4),
                ),
            ] {
                let agent = &client.agent;
                assert_eq!(
                    agent.https_only,
                    policy.scheme() == Scheme::Https,
                    "{program}"
                );
                assert_eq!(agent.redirects, policy.redirects(), "{program}");
                let (per_host, in_all) = agent.pool.sizes();
                match (policy.idle(), kept) {
                    (Idle::Closed(_), _) => assert_eq!((per_host, in_all), (0, 0), "{program}"),
                    (Idle::Kept, Some(kept)) => {
                        assert_eq!((per_host, in_all), (kept, kept * 8), "{program}");
                    }
                    (Idle::Kept, None) => assert!(per_host > 0, "{program}"),
                }
            }
        }
    }

    /// A redirect's `Location` is read against the address it came from:
    /// an absolute address, a network path, a path, a query, a relative
    /// path, none at all; an address of another scheme none. Technique:
    /// one of each kind of RFC 3986 section 4.2's references, dot segments
    /// among them. Oracle: RFC 3986 section 5.4's examples, read against
    /// this base.
    #[test]
    fn a_location_is_read_against_the_address_it_came_from() {
        let from = Address::read("https://registry.test:8443/v2/a?x=1").expect("an address");
        for (location, read) in [
            ("http://elsewhere.test/b", Some("http://elsewhere.test/b")),
            ("//mirror.test/c", Some("https://mirror.test/c")),
            ("/d?e=2", Some("https://registry.test:8443/d?e=2")),
            ("?f=3", Some("https://registry.test:8443/v2/a?f=3")),
            // A relative path, merged with the directory it came from, as
            // a feed's CDN answers (`Location: scores-2026-12-27.csv.gz`).
            (
                "scores.csv.gz",
                Some("https://registry.test:8443/v2/scores.csv.gz"),
            ),
            ("b/c?g=4#h", Some("https://registry.test:8443/v2/b/c?g=4")),
            ("../up", Some("https://registry.test:8443/up")),
            ("../../../above", Some("https://registry.test:8443/above")),
            ("./", Some("https://registry.test:8443/v2/")),
            ("..", Some("https://registry.test:8443/")),
            ("/a/./b/../c/.", Some("https://registry.test:8443/a/c/")),
            ("", Some("https://registry.test:8443/v2/a?x=1")),
            ("#only", Some("https://registry.test:8443/v2/a?x=1")),
            ("HTTPS://Mirror.Test/d", Some("https://mirror.test/d")),
            // RFC 3986 section 5.4.2's abnormal examples, on this base.
            ("g;x=1/../y", Some("https://registry.test:8443/v2/y")),
            ("g?y/./x", Some("https://registry.test:8443/v2/g?y/./x")),
            ("./g:h", Some("https://registry.test:8443/v2/g:h")),
            // Outside RFC 3986's grammar, or of another scheme: no
            // address at all.
            ("/a b", None),
            ("/%zz", None),
            ("ftp://files.test/", None),
            ("mailto:someone", None),
        ] {
            assert_eq!(
                from.resolve(location)
                    .ok()
                    .map(|address| address.to_string())
                    .as_deref(),
                read,
                "{location}"
            );
        }
        // Why, by atomos-uri's refusal -- the component and the byte -- or
        // the scheme.
        for (location, why) in [
            (
                "/a b",
                "the path holds the byte 0x20, a byte it does not take, at byte 2",
            ),
            (
                "/%zz",
                "the path holds a `%` not followed by two hexadecimal digits, at byte 1",
            ),
            ("mailto:someone", "it is no absolute http or https address"),
        ] {
            let refused = from.resolve(location).expect_err("no address");
            assert_eq!(atomos_error::said(&refused), why, "{location}");
        }
        assert_eq!(from.to_string(), "https://registry.test:8443/v2/a?x=1");
        assert_eq!(from.host_field(), "registry.test:8443");
        assert_eq!(from.origin(), "https://registry.test:8443");
        let plain = Address::read("http://Archive.Test.:80?q").expect("an address");
        assert_eq!(plain.to_string(), "http://archive.test/?q");
        assert_eq!(plain.key(), (false, "archive.test".to_owned(), 80));
    }

    /// The method a redirect is followed with, as RFC 9110 section 15.4
    /// lets a client choose it: `303`, `301` and `302` ask the new address
    /// with `GET`, without the body; `307` and `308` keep the method and
    /// the body -- and are the answer where the body cannot be sent again
    /// -- and no redirect takes the request's `Authorization` along.
    /// Technique: partition of the statuses and bodies. Oracle: the
    /// requests the servers heard.
    #[test]
    fn a_redirect_is_followed_with_the_method_and_body_its_status_allows() {
        let moved = |status: &str, to: &str| answer(status, &format!("Location: {to}\r\n"), "");
        let client = crate::tests::client(plain(policy::REGISTRY));
        for (status, method, body) in [
            ("303 See Other", "GET ", ""),
            ("302 Found", "GET ", ""),
            ("307 Temporary Redirect", "POST ", "bytes"),
            ("308 Permanent Redirect", "POST ", "bytes"),
        ] {
            let (target, followed) = answering(vec![answer("200 OK", "", "here")]);
            let (url, server) = answering(vec![moved(status, &format!("{target}next"))]);
            let read = client
                .post(&url)
                .header("Authorization", "Bearer s3cr3t")
                .send(b"bytes", bound())
                .expect("followed")
                .read();
            assert_eq!(read.expect("its body"), b"here", "{status}");
            let heard = server.join().expect("the server");
            assert!(heard[0].contains("s3cr3t"), "{heard:?}");
            let heard = followed.join().expect("the server it was redirected to");
            assert!(
                heard[0].starts_with(&format!("{method}/next ")),
                "{status}: {heard:?}"
            );
            assert!(
                heard[0].ends_with(&format!("\r\n\r\n{body}")),
                "{status}: {heard:?}"
            );
            assert!(!heard[0].contains("s3cr3t"), "{status}: {heard:?}");
        }
        // A body read as it is sent cannot be sent again: the `307` is the
        // answer. A `DELETE` is not asked again elsewhere either.
        let (url, server) = answering(vec![moved("307 Temporary Redirect", "/again")]);
        let answered = client
            .post(&url)
            .send_from(&mut &b"once"[..], bound())
            .expect("an answer");
        assert_eq!(answered.status(), 307);
        server.join().expect("the server");
        let (url, server) = answering(vec![moved("308 Permanent Redirect", "/again")]);
        let answered = client.delete(&url).call(bound()).expect("an answer");
        assert_eq!(answered.status(), 308);
        server.join().expect("the server");
        // A redirect with no `Location` is an answer; one to an address of
        // a scheme not HTTP's, a redirect not followed.
        let (url, server) = answering(vec![answer("301 Moved Permanently", "", "")]);
        assert_eq!(
            client.get(&url).call(bound()).expect("an answer").status(),
            301
        );
        server.join().expect("the server");
        let (url, server) = answering(vec![moved("301 Moved Permanently", "ftp://files.test/a")]);
        let refused = client.get(&url).call(bound()).expect_err("not followed");
        assert_eq!(
            atomos_error::said(&refused),
            format!(
                "{} redirected the request to an address no request is made to: it is no \
                 absolute http or https address",
                authority(&url)
            )
        );
        server.join().expect("the server");
    }

    // Ports ureq-proto 0.7.3: client/test/state_redirect.rs redirect_methods_and_body_headers, dont_keep_body_headers_when_method_changes, dont_keep_partial_upload_range_or_trailer_on_see_other, dont_keep_upload_digests_or_last_modified_on_see_other, keep_content_type_when_method_is_retained
    /// Verifies: REQ-HTTP-32. Technique: partition. Oracle: specification
    /// (decision 0405 point 7 as amended, the request the second server
    /// heard).
    ///
    /// Partition of the redirects by whether they make the request a
    /// `GET`: after a `303` to the same host none of a content's fields
    /// goes along -- those item 5 names, a range, the digests and the
    /// disposition --, while
    /// a field that says nothing of the content does; after a `307` every
    /// one goes along with the content.
    #[test]
    fn a_redirect_that_makes_the_request_a_get_takes_none_of_the_content_s_fields() {
        let moved = |status: &str, to: &str| answer(status, &format!("Location: {to}\r\n"), "");
        let client = crate::tests::client(plain(policy::REGISTRY));
        let described = [
            ("Content-Encoding", "gzip"),
            ("Content-Language", "de"),
            ("Content-Location", "/upload"),
            ("Content-Type", "text/plain"),
            (
                "Digest",
                "sha-256=X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=",
            ),
            ("Last-Modified", "Tue, 29 Dec 2026 02:00:00 GMT"),
            ("Content-Range", "bytes 0-4/5"),
            (
                "Content-Digest",
                "sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=:",
            ),
            (
                "Repr-Digest",
                "sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=:",
            ),
            ("Content-MD5", "XUFAKrxLKna5cZ2REBfFkg=="),
            ("Content-Disposition", "attachment; filename=hello.txt"),
        ];
        for (status, method, kept) in [
            ("303 See Other", "GET ", false),
            ("307 Temporary Redirect", "POST ", true),
        ] {
            let (target, followed) = answering(vec![answer("200 OK", "", "here")]);
            let (url, server) = answering(vec![moved(status, &format!("{target}next"))]);
            let mut request = client.post(&url).header("Accept", "text/plain");
            for (name, value) in described {
                request = request.header(name, value);
            }
            let read = request.send(b"hello", bound()).expect("followed").read();
            assert_eq!(read.expect("its body"), b"here", "{status}");
            let first = server.join().expect("the server");
            let heard = followed.join().expect("the server it was redirected to");
            assert!(heard[0].starts_with(method), "{status}: {heard:?}");
            assert!(heard[0].contains("\r\nAccept: text/plain\r\n"), "{heard:?}");
            for (name, value) in described {
                let line = format!("\r\n{name}: {value}\r\n");
                assert!(first[0].contains(&line), "{name}: {first:?}");
                assert_eq!(heard[0].contains(&line), kept, "{status} {name}: {heard:?}");
            }
        }
    }

    // Ports ureq-proto 0.7.3: client/test/state_redirect.rs empty_location_stops_redirect
    /// Verifies: REQ-HTTP-33. Technique: partition. Oracle: specification.
    ///
    /// Of the `Location`s a redirect may carry, the empty one names no
    /// other place to ask: the answer is the answer, as without a
    /// `Location`, and nothing is asked again.
    #[test]
    fn an_answer_whose_location_is_empty_is_taken_as_it_came() {
        let client = crate::tests::client(plain(policy::REGISTRY));
        for status in [
            "301 Moved Permanently",
            "302 Found",
            "303 See Other",
            "307 Temporary Redirect",
        ] {
            let (url, server) = answering(vec![answer(status, "Location: \r\n", "moved")]);
            let answered = client.get(&url).call(bound()).expect("an answer");
            assert_eq!(answered.status().to_string(), status[..3], "{status}");
            assert_eq!(answered.read().expect("its body"), b"moved", "{status}");
            assert_eq!(server.join().expect("the server").len(), 1, "{status}");
        }
    }

    // Ports ureq-proto 0.7.3: client/test/state_redirect.rs keep_host_header_only_for_same_host, returning_to_original_host_does_not_restore_host_override
    /// Verifies: REQ-HTTP-35. Technique: state-transition. Oracle:
    /// specification (RFC 9110 section 7.2, the requests the servers
    /// heard).
    ///
    /// A `Host` the caller named goes along to the same host and is gone
    /// once a redirect left it, also when a later redirect comes back to
    /// the first host.
    #[test]
    fn a_host_named_by_the_caller_follows_the_same_host_and_never_comes_back() {
        let moved = |to: &str| answer("302 Found", &format!("Location: {to}\r\n"), "");
        let client = crate::tests::client(plain(policy::REGISTRY));
        let (last, back) = answering(vec![answer("200 OK", "", "here")]);
        let (elsewhere, away_server) = answering(vec![moved(&format!("{last}back"))]);
        let elsewhere = elsewhere.replace("127.0.0.1", "localhost");
        let (same, same_server) = answering(vec![moved(&format!("{elsewhere}away"))]);
        let (url, server) = answering(vec![moved(&format!("{same}again"))]);
        let read = client
            .get(&url)
            .header("Host", "printer.test")
            .call(bound())
            .expect("followed")
            .read();
        assert_eq!(read.expect("its body"), b"here");
        assert!(server.join().expect("the first")[0].contains("\r\nHost: printer.test\r\n"));
        let heard = same_server.join().expect("the same host");
        assert!(heard[0].contains("\r\nHost: printer.test\r\n"), "{heard:?}");
        let heard = away_server.join().expect("another host");
        assert!(!heard[0].contains("printer.test"), "{heard:?}");
        let heard = back.join().expect("the first host again");
        assert!(!heard[0].contains("printer.test"), "{heard:?}");
    }

    /// Verifies: REQ-HTTP-36. Technique: partition. Oracle: specification
    /// (decision 0405 point 7, the requests the servers heard).
    ///
    /// Partition of the redirects by where they lead and whether they keep
    /// the method: to the same host and to another, by a `302` and by a
    /// `307`, neither `Authorization` nor `Cookie` goes along, and the
    /// proxy's `Proxy-Authorization` only to the same host.
    #[test]
    fn credentials_follow_no_redirect_and_the_proxy_s_only_to_the_same_host() {
        let moved = |status: &str, to: &str| answer(status, &format!("Location: {to}\r\n"), "");
        let client = crate::tests::client(plain(policy::REGISTRY));
        for status in ["302 Found", "307 Temporary Redirect"] {
            for elsewhere in [false, true] {
                let (target, followed) = answering(vec![answer("200 OK", "", "here")]);
                let target = if elsewhere {
                    target.replace("127.0.0.1", "localhost")
                } else {
                    target
                };
                let (url, server) = answering(vec![moved(status, &format!("{target}next"))]);
                let read = client
                    .post(&url)
                    .header("Authorization", "Bearer s3cr3t")
                    .header("Cookie", "session=c00k1e")
                    .header("Proxy-Authorization", "Basic pr0xy")
                    .send(b"bytes", bound())
                    .expect("followed")
                    .read();
                assert_eq!(read.expect("its body"), b"here", "{status}");
                let first = server.join().expect("the server");
                for sent in ["s3cr3t", "c00k1e", "pr0xy"] {
                    assert!(first[0].contains(sent), "{sent}: {first:?}");
                }
                let heard = followed.join().expect("the server it was redirected to");
                for gone in ["s3cr3t", "c00k1e"] {
                    assert!(!heard[0].contains(gone), "{status} {gone}: {heard:?}");
                }
                assert_eq!(
                    heard[0].contains("\r\nProxy-Authorization: Basic pr0xy\r\n"),
                    !elsewhere,
                    "{status}: {heard:?}"
                );
            }
        }
    }

    /// A redirect to another host takes neither the `Host` the caller
    /// named nor the proxy's credentials along, whatever its status; a
    /// body's type follows its body alone. Technique: a `303` and a `307`
    /// to another name of the loopback. Oracle: RFC 9110 sections 7.2 and
    /// 15.4, the request the second server heard.
    #[test]
    fn a_redirect_to_another_host_takes_no_host_nor_proxy_credentials() {
        let moved = |status: &str, to: &str| answer(status, &format!("Location: {to}\r\n"), "");
        let client = crate::tests::client(plain(policy::REGISTRY));
        // To another host, a `Host` the caller named does not follow, nor
        // the proxy's credentials; a body's type does not follow a `GET`.
        let (target, followed) = answering(vec![answer("200 OK", "", "here")]);
        let elsewhere = target.replace("127.0.0.1", "localhost");
        let (url, server) = answering(vec![moved("303 See Other", &format!("{elsewhere}next"))]);
        let read = client
            .post(&url)
            .header("Host", "printer.test")
            .header("Proxy-Authorization", "Basic s3cr3t")
            .header("Content-Type", "text/plain")
            .send(b"bytes", bound())
            .expect("followed")
            .read();
        assert_eq!(read.expect("its body"), b"here");
        assert!(server.join().expect("the server")[0].contains("\r\nHost: printer.test\r\n"));
        let heard = followed.join().expect("the server it was redirected to");
        let host = elsewhere
            .trim_start_matches("http://")
            .trim_end_matches('/');
        assert!(
            heard[0].contains(&format!("\r\nHost: {host}\r\n")),
            "{heard:?}"
        );
        for gone in ["printer.test", "s3cr3t", "Content-Type"] {
            assert!(!heard[0].contains(gone), "{gone}: {heard:?}");
        }
        // A `307` to another host keeps the body and its type, never the
        // caller's `Host` nor the proxy's credentials.
        let (target, followed) = answering(vec![answer("200 OK", "", "here")]);
        let elsewhere = target.replace("127.0.0.1", "localhost");
        let (url, server) = answering(vec![moved(
            "307 Temporary Redirect",
            &format!("{elsewhere}kept"),
        )]);
        let read = client
            .post(&url)
            .header("Host", "printer.test")
            .header("Proxy-Authorization", "Basic s3cr3t")
            .header("Content-Type", "text/plain")
            .send(b"bytes", bound())
            .expect("followed")
            .read();
        assert_eq!(read.expect("its body"), b"here");
        server.join().expect("the server");
        let heard = followed.join().expect("the server it was redirected to");
        assert!(heard[0].starts_with("POST /kept "), "{heard:?}");
        assert!(
            heard[0].contains("\r\nContent-Type: text/plain\r\n"),
            "{heard:?}"
        );
        assert!(heard[0].ends_with("\r\n\r\nbytes"), "{heard:?}");
        for gone in ["printer.test", "s3cr3t"] {
            assert!(!heard[0].contains(gone), "{gone}: {heard:?}");
        }
    }
}
