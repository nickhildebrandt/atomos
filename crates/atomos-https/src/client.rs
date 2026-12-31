// SPDX-License-Identifier: Apache-2.0

//! The one client over the network: the driver's [`atomos_http_agent::Client`]
//! made with this crate's connections ([`crate::network`]) -- the machine's
//! resolver, TCP, a proxy it is handed, TLS with the trust its constructor
//! gives -- and asked as the driver's client is.

use std::net::SocketAddr;
use std::sync::OnceLock;
use std::time::Duration;

use atomos_cryptography::tls;
use atomos_cryptography::tls::revocation::{Authority, Checked};
use atomos_http_agent::policy::Policy;
use atomos_http_agent::{Bodied, Bodiless, Request};

use crate::network::{Network, OFFERED, Trust};
use crate::proxy::Proxies;
use crate::resolver::{Addressing, Machine};

/// A program's client over the network: its [`Policy`], its connections,
/// and the hosts the configuration handed it ([`Client::reaching`]). A
/// clone shares its connections and the hosts handed to it.
#[derive(Debug, Clone)]
pub struct Client(atomos_http_agent::Client);

impl Client {
    /// A client of `policy`, trusting the machine's store, each server's
    /// chain judged as `checked` says -- the program's source, made once
    /// in its `main` --, asking the machine's resolver -- again where it
    /// says its failure is temporary -- and through no proxy.
    #[must_use]
    pub fn new(policy: Policy, checked: Checked) -> Self {
        let trust = Trust::machine(&policy, checked);
        Self::over_network(policy, Network::of(&policy, trust), None)
    }

    /// [`Client::new`], connecting through the proxy of `proxies` for the
    /// scheme of each address asked for, where it takes the host on the
    /// port asked for ([`Proxies::taking`]), keeping up to `per_host`
    /// connections to one host between requests -- eight times as many in
    /// all -- where its policy keeps any
    /// ([`atomos_http_agent::policy::Idle::Kept`]), and giving up each wait
    /// for input -- before an answer begins and within its body alike --
    /// once nothing has arrived for `still`: a peer alive but silent is
    /// said as [`atomos_http_agent::StoodStill`]
    /// ([`atomos_http_agent::stood_still`]) rather than waited out for the
    /// whole of a body's time. No name a proxy takes is looked up on the machine: the
    /// proxy's own address is.
    #[must_use]
    pub fn through(
        policy: Policy,
        proxies: Proxies,
        (per_host, still): (usize, Duration),
        checked: Checked,
    ) -> Self {
        let trust = Trust::machine(&policy, checked);
        let network = Network {
            proxies,
            still: Some(still),
            ..Network::of(&policy, trust)
        };
        Self::over_network(policy, network, Some(per_host))
    }

    /// A client of `policy` that trusts the roots `pem` holds, and only
    /// them -- not the machine's store: for a world a test stands up
    /// itself, or a service whose own authority alone certifies it (a
    /// cluster's API servers). Its servers are atomos's own, so a
    /// connection ends only with TLS's closure
    /// ([`atomos_http_agent::Incomplete`]). Whose authority `pem` is,
    /// `authority`, decides what a chain to it is asked of.
    ///
    /// # Errors
    ///
    /// [`tls::Error`] where `pem` holds no certificate OpenSSL reads.
    pub fn trusting_only(
        policy: Policy,
        pem: &str,
        authority: Authority,
        checked: Checked,
    ) -> Result<Self, tls::Error> {
        let client =
            tls::Client::trusting_only(pem.as_bytes(), authority, checked)?.offering(OFFERED)?;
        Ok(Self::trusting(policy, client))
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
        authority: Authority,
        checked: Checked,
    ) -> Result<Self, tls::Error> {
        let client =
            tls::Client::trusting_only_presenting(pem.as_bytes(), certified, authority, checked)?
                .offering(OFFERED)?;
        Ok(Self::trusting(policy, client))
    }

    /// A client of `policy` for one server that is not atomos's, certified
    /// by the authority `pem` holds alone, presenting `certified` to it:
    /// the telemetry receiver outside the project's domain, by the
    /// authority the project names (decision 0122). It is asked as every
    /// server that is not atomos's is, as its declared exception in
    /// `exceptions` allows where one names it
    /// ([`tls::Client::trusting_authority_presenting`]); its end is read as
    /// atomos's own servers' are, the receiver chosen for atomos to ship to.
    ///
    /// # Errors
    ///
    /// [`tls::Error`] where `pem` holds no certificate OpenSSL reads.
    pub fn trusting_authority_presenting(
        policy: Policy,
        pem: &str,
        certified: &tls::Certified,
        exceptions: &tls::Exceptions,
        authority: Authority,
        checked: Checked,
    ) -> Result<Self, tls::Error> {
        let client = tls::Client::trusting_authority_presenting(
            pem.as_bytes(),
            certified,
            exceptions,
            authority,
            checked,
        )?
        .offering(OFFERED)?;
        Ok(Self::trusting(policy, client))
    }

    /// A client of `policy` whose TLS is `client`'s, trusting the roots it
    /// was given alone.
    fn trusting(policy: Policy, client: tls::Client) -> Self {
        let network = Network::of(&policy, Trust::Roots(client));
        Self::over_network(policy, network, None)
    }

    /// A client for one device of the local network that certifies itself
    /// -- a scanner, a printer (decision 0224) -- its connections taking the
    /// device by the key `confirmed` names and by nothing else: no
    /// authority, no name ([`tls::Device`]). With nothing confirmed, no
    /// request is made: the handshake ends at the device's certificate,
    /// and the failure says what it showed ([`crate::device_refusal`]).
    /// It asks `https` addresses alone: a plain `http` one is refused
    /// before anything is sent, so that no caller reaches a device past its
    /// key by the scheme it writes. Each connection is watched for the
    /// device's network gone, and ended within ten seconds of its last word
    /// where it is (desktop-quality SC-7), however long the request's own
    /// times are: a device that is only slow answers the kernel's probes.
    /// No connection is kept idle for the next request: each is closed once
    /// its answer is read, so that no connection lies in a pool to be
    /// probed while nothing is asked of the device (decision 0224, amended
    /// 2026-12-23) -- a handshake on the local network is the price of each
    /// request, which an eSCL job's few requests pay. It takes no
    /// [`Checked`]: a device's key is confirmed by itself, under no
    /// authority a revocation list or the register names -- nothing to
    /// check, not a check left out.
    #[must_use]
    pub fn for_device(policy: Policy, confirmed: Option<tls::Fingerprint>) -> Self {
        Self::over_network(policy, device(&policy, confirmed), Some(0))
    }

    /// [`Client::new`], every connection made to `address` whatever host
    /// a request's address names, as curl's `--connect-to` makes it: a
    /// device reached at a port its address leaves out.
    #[must_use]
    pub fn connecting_to(policy: Policy, address: SocketAddr, checked: Checked) -> Self {
        let trust = Trust::machine(&policy, checked);
        let network = Network {
            lookup: Addressing::At(address),
            ..Network::of(&policy, trust)
        };
        Self::over_network(policy, network, None)
    }

    /// A client of `policy` over `network`, keeping `per_host` connections
    /// to a host, or as many as its policy says where it says none.
    pub(crate) fn over_network(policy: Policy, network: Network, per_host: Option<usize>) -> Self {
        Self(atomos_http_agent::Client::connecting(
            policy,
            Box::new(network),
            per_host,
        ))
    }

    /// This client, reaching the host of `address` too: one the
    /// configuration names, or a test's server -- for a policy whose reach
    /// is [`atomos_http_agent::policy::Reach::Named`]. An address with no
    /// host adds none. Its clones reach it too: they are the one client.
    #[must_use]
    pub fn reaching(self, address: &str) -> Self {
        Self(self.0.reaching(address))
    }

    /// A `GET` of `address`.
    #[must_use]
    pub fn get(&self, address: &str) -> Request<'_, Bodiless> {
        self.0.get(address)
    }

    /// A `HEAD` of `address`.
    #[must_use]
    pub fn head(&self, address: &str) -> Request<'_, Bodiless> {
        self.0.head(address)
    }

    /// A `POST` to `address`.
    #[must_use]
    pub fn post(&self, address: &str) -> Request<'_, Bodied> {
        self.0.post(address)
    }

    /// A `PUT` to `address`: its body written over what the address holds.
    #[must_use]
    pub fn put(&self, address: &str) -> Request<'_, Bodied> {
        self.0.put(address)
    }

    /// A `DELETE` of `address`.
    #[must_use]
    pub fn delete(&self, address: &str) -> Request<'_, Bodiless> {
        self.0.delete(address)
    }

    /// A `PATCH` of `address`: its body a change to what the address holds,
    /// in the form its content type names (RFC 5789).
    #[must_use]
    pub fn patch(&self, address: &str) -> Request<'_, Bodied> {
        self.0.patch(address)
    }
}

impl From<Client> for atomos_http_agent::Client {
    /// The driver's client it is: what a caller that asks over the network
    /// and over a device's links alike holds -- a scanner's.
    fn from(client: Client) -> Self {
        client.0
    }
}

/// How a client for one device connects ([`Client::for_device`]): every
/// name looked up anew, the device taken by the key `confirmed` names, each
/// connection watched for its network gone, `https` alone.
pub(crate) fn device(policy: &Policy, confirmed: Option<tls::Fingerprint>) -> Network {
    Network {
        lookup: Addressing::Each(Box::new(Machine)),
        liveness: Some(crate::tcp::NEARBY),
        secure_only: true,
        ..Network::of(policy, Trust::Device(OnceLock::new(), confirmed))
    }
}
