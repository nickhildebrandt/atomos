// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The transport of the link attestation's two ends (D-20261224-1337): one
//! endpoint that answers attempts and starts its own, its configuration
//! the link's -- the project's versions alone, no stateless reset, no path
//! MTU discovery, every keyed Initial without a valid token answered with
//! a Retry -- and the [`Prefilter`] in front of it, so that every datagram
//! passes the pre-filter's steps before the endpoint reads it.
//!
//! It holds no socket and reads no clock, as the endpoint does not: the
//! service hands it each datagram with the time and its addresses, and
//! sends what it answers.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use bytes::BytesMut;

use crate::config::{ClientConfig, EndpointConfig, Misconfigured, ServerConfig, TransportConfig};
use crate::connection::Connection;
use crate::crypto::Cryptography;
use crate::endpoint::{ConnectionHandle, DatagramEvent, Endpoint, Unstarted};
use crate::prefilter::{Budgets, Dropped, Prefilter};
use crate::shared::{ConnectionEvent, EcnCodepoint, EndpointEvent};
use crate::{Instant, Transmit};

atomos_error::error! {
    /// Why a link's transport could not be made.
    #[derive(Debug)]
    pub enum Error {
        /// A configuration's keys could not be drawn.
        #[error("the transport's configuration could not be made")]
        Configured(#[source] Misconfigured),
        /// The endpoint's seed could not be drawn.
        #[error("the endpoint's seed could not be drawn")]
        Unseeded(#[source] atomos_cryptography::random::Unavailable),
    }
}

/// What a datagram the transport took in came to.
#[derive(Debug)]
pub enum Received {
    /// The pre-filter dropped it; nothing is sent back.
    Dropped(Dropped),
    /// It is a connection's event, to be handed to the connection.
    Event(ConnectionHandle, ConnectionEvent),
    /// An attempt within the budgets with a valid token, accepted: its
    /// handshake has begun.
    Accepted(ConnectionHandle, Box<Connection>),
    /// An attempt answered with a Retry, to be sent.
    Retried(Transmit),
    /// The endpoint answered it by itself (a close of an attempt it
    /// refused), to be sent.
    Answered(Transmit),
    /// It was taken in with nothing to do, or the endpoint ignored it.
    Ignored,
}

/// One end of the link attestation's transport: an endpoint behind its
/// pre-filter.
#[derive(Debug)]
pub struct Transport {
    /// The endpoint.
    endpoint: Endpoint,
    /// What every datagram passes first.
    prefilter: Prefilter,
    /// The configuration of the connections it starts.
    client: ClientConfig,
}

impl Transport {
    /// The transport of an end that answers and starts `crypto`'s links,
    /// its pre-filter holding `budgets`, its Retry tokens counted from
    /// `now`.
    ///
    /// # Errors
    ///
    /// [`Error`]: no key, seed or connection ID key could be drawn.
    pub fn new(crypto: &Cryptography, budgets: Budgets, now: Instant) -> Result<Self, Error> {
        let mut endpoint_config =
            EndpointConfig::new(crypto.versions()).map_err(Error::Configured)?;
        endpoint_config.stateless_reset(false);
        let mut transport = TransportConfig::default();
        transport.mtu_discovery_config(None);
        let transport = Arc::new(transport);
        let mut server = ServerConfig::new(crypto.clone(), now).map_err(Error::Configured)?;
        server.transport_config(transport.clone());
        let mut client = ClientConfig::new(crypto.clone());
        client.transport_config(transport);
        let endpoint = Endpoint::new(Arc::new(endpoint_config), Some(Arc::new(server)), false)
            .map_err(Error::Unseeded)?;
        Ok(Self {
            endpoint,
            prefilter: Prefilter::new(crypto.clone(), budgets),
            client,
        })
    }

    /// Takes in `datagram`, which came from `remote` to `local_ip` at
    /// `now`, marked `ecn`; what to send back is written into `buffer`.
    pub fn receive(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        local_ip: Option<IpAddr>,
        ecn: Option<EcnCodepoint>,
        datagram: BytesMut,
        buffer: &mut Vec<u8>,
    ) -> Received {
        if let Err(dropped) = self
            .prefilter
            .admit(&self.endpoint, now, remote, local_ip, &datagram)
        {
            return Received::Dropped(dropped);
        }
        match self
            .endpoint
            .handle(now, remote, local_ip, ecn, datagram, buffer)
        {
            Some(DatagramEvent::ConnectionEvent(handle, event)) => Received::Event(handle, event),
            // An attempt is a datagram the endpoint routes nowhere, as the
            // pre-filter's step 0 asked of it first: so the pre-filter read
            // it whole -- an Initial that opened, within the budgets.
            Some(DatagramEvent::NewConnection(incoming)) => {
                // An attempt that answers a Retry already -- one with a valid
                // token -- is accepted, since no second Retry may be sent; so
                // the endpoint never hands one back unretried, which would
                // hold its slot.
                if incoming.remote_address_validated() || !incoming.may_retry() {
                    match self.endpoint.accept(incoming, now, buffer, None) {
                        Ok((handle, connection)) => {
                            Received::Accepted(handle, Box::new(connection))
                        }
                        Err(error) => error.response.map_or(Received::Ignored, Received::Answered),
                    }
                } else {
                    // An attempt that may be retried is; one the Retry cannot
                    // be made for is gone with nothing sent.
                    self.endpoint
                        .retry(incoming, buffer)
                        .map_or(Received::Ignored, Received::Retried)
                }
            }
            // What the endpoint answers by itself -- a Version Negotiation,
            // a stateless reset, the close of an Initial to a short ID --
            // answers datagrams the pre-filter drops: none comes here, and
            // nothing is sent for a datagram the endpoint takes in alone.
            Some(DatagramEvent::Response(_)) | None => Received::Ignored,
        }
    }

    /// Starts a connection to the link's other end at `remote` at `now`.
    ///
    /// # Errors
    ///
    /// [`Unstarted`], as [`Endpoint::connect`] says.
    pub fn connect(
        &mut self,
        now: Instant,
        remote: SocketAddr,
    ) -> Result<(ConnectionHandle, Connection), Unstarted> {
        self.endpoint.connect(now, self.client.clone(), remote)
    }

    /// Takes in connection `handle`'s `event`; answers the event the
    /// connection is to take in turn, where there is one.
    pub fn handle_event(
        &mut self,
        handle: ConnectionHandle,
        event: EndpointEvent,
    ) -> Option<ConnectionEvent> {
        self.endpoint.handle_event(handle, event)
    }

    /// The endpoint behind the pre-filter.
    #[must_use]
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// The pre-filter.
    #[must_use]
    pub fn prefilter(&self) -> &Prefilter {
        &self.prefilter
    }
}
