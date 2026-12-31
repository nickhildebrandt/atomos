// SPDX-License-Identifier: Apache-2.0

//! Follows `openssl`: `src/ssl/connector.rs`; changed by atomos as the crate's
//! `ATTRIBUTION.md` says file by file.
//!
//! A client's and a server's context for TLS, set up as a connection over
//! the open Internet wants one: the connector, which verifies the server's
//! certificate and name, and the acceptor, after Mozilla's server-side
//! recommendations (version 5, "modern": TLS 1.3 alone). Mozilla's
//! "intermediate" configuration, whose finite-field Diffie-Hellman group a
//! server would load, is left out (decision 0261): no custom DH group is
//! read, and a server that must speak TLS 1.2 narrows the modern one.
//!
//! ```compile_fail,E0599
//! use atomos_openssl::ssl::{SslAcceptor, SslMethod};
//!
//! let intermediate = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server());
//! ```
//!
//! ```compile_fail,E0432
//! use atomos_openssl::dh::Dh;
//! ```

use std::io::{Read, Write};
use std::net::IpAddr;
use std::ops::{Deref, DerefMut};

use crate::error::ErrorStack;
use crate::ssl::{
    Ssl, SslContext, SslContextBuilder, SslContextRef, SslMethod, SslMode, SslOptions, SslRef,
    SslStream, SslVerifyMode, SslVersion, Unfinished,
};

/// The ciphers a connector offers below TLS 1.3: OpenSSL's defaults
/// without those with no authentication or encryption and the broken ones.
const CONNECTOR_CIPHERS: &str =
    "DEFAULT:!aNULL:!eNULL:!MD5:!3DES:!DES:!RC4:!IDEA:!SEED:!aDSS:!SRP:!PSK";

/// The cipher suites of TLS 1.3 the modern configuration offers.
const TLS13_SUITES: &str =
    "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256";

/// A context with what a connector and an acceptor share: no compression,
/// a fresh key for each exchange, writes that return after a record, reads
/// that go on past a message of the protocol's own, and buffers freed when
/// idle.
fn context(method: SslMethod) -> Result<SslContextBuilder, ErrorStack> {
    let mut context = SslContextBuilder::new(method)?;
    // SSL 2.0, and a key kept between exchanges, OpenSSL 3 no longer has:
    // their options are 0 there, and are not set.
    let options = (SslOptions::ALL | SslOptions::NO_COMPRESSION | SslOptions::NO_SSLV3)
        & !SslOptions::DONT_INSERT_EMPTY_FRAGMENTS;
    context.set_options(options);
    context.set_mode(
        SslMode::AUTO_RETRY
            | SslMode::ACCEPT_MOVING_WRITE_BUFFER
            | SslMode::ENABLE_PARTIAL_WRITE
            | SslMode::RELEASE_BUFFERS,
    );
    Ok(context)
}

/// A client's context for TLS: it verifies the server's certificate
/// against the roots its caller gives it, and the server's name against
/// the certificate.
#[derive(Debug)]
pub struct SslConnector(SslContext);

impl SslConnector {
    /// `SSL_CTX_new()`, `SSL_CTX_set_cipher_list()` and `SSL_CTX_set_verify()`
    /// (`openssl/ssl.h`): a builder of a connector: the shared settings, the
    /// connector's ciphers, and the peer verified -- against no root yet: its
    /// store is empty, and every server is refused until the caller gives it
    /// the roots it trusts. OpenSSL's own default store
    /// (`SSL_CTX_set_default_verify_paths`), the bundle where its build
    /// looks, is never read: every caller trusts roots of its own choosing
    /// or found by a rule of its own, and parsing the whole bundle for a
    /// store that is then replaced cost each client milliseconds and
    /// three quarters of a megabyte.
    ///
    /// # Errors
    ///
    /// OpenSSL's, where it refuses to make the context or one setting.
    #[doc(alias = "SSL_CTX_new")]
    #[doc(alias = "SSL_CTX_set_default_verify_paths")]
    #[doc(alias = "SSL_CTX_set_cipher_list")]
    #[doc(alias = "SSL_CTX_set_verify")]
    pub fn builder(method: SslMethod) -> Result<SslConnectorBuilder, ErrorStack> {
        let mut context = context(method)?;
        context.set_cipher_list(CONNECTOR_CIPHERS)?;
        context.set_verify(SslVerifyMode::PEER);
        Ok(SslConnectorBuilder(context))
    }

    /// `SSL_new()` (`openssl/ssl.h`), `SSL_set_tlsext_host_name()`
    /// (`openssl/tls1.h`), `X509_VERIFY_PARAM_set1_host()`
    /// (`openssl/x509_vfy.h`) and `SSL_connect()` (`openssl/ssl.h`): a client's
    /// TLS session over `stream`, its handshake made, with `domain` the name
    /// the server is asked for and verified by.
    ///
    /// # Errors
    ///
    /// [`Unfinished`], where the session could not be set up or its
    /// handshake did not finish.
    #[doc(alias = "SSL_new")]
    #[doc(alias = "SSL_set_tlsext_host_name")]
    #[doc(alias = "X509_VERIFY_PARAM_set1_host")]
    #[doc(alias = "SSL_connect")]
    pub fn connect<S>(&self, domain: &str, stream: S) -> Result<SslStream<S>, Unfinished<S>>
    where
        S: Read + Write,
    {
        self.configure()?.connect(domain, stream)
    }

    /// `SSL_new()` (`openssl/ssl.h`): the settings of one session before it
    /// connects.
    ///
    /// # Errors
    ///
    /// OpenSSL's, where it refuses to make the session.
    #[doc(alias = "SSL_new")]
    pub fn configure(&self) -> Result<ConnectConfiguration, ErrorStack> {
        Ssl::new(&self.0).map(|ssl| ConnectConfiguration {
            ssl,
            indicate_name: true,
            verify_hostname: true,
        })
    }

    /// The context the connector makes its sessions from.
    #[must_use]
    pub fn context(&self) -> &SslContextRef {
        &self.0
    }
}

/// A builder of an [`SslConnector`]: its context, changed through
/// `SslContextBuilder`'s methods.
#[derive(Debug)]
pub struct SslConnectorBuilder(SslContextBuilder);

impl SslConnectorBuilder {
    /// The connector of this context.
    #[must_use]
    pub fn build(self) -> SslConnector {
        SslConnector(self.0.build())
    }
}

impl Deref for SslConnectorBuilder {
    type Target = SslContextBuilder;

    fn deref(&self) -> &SslContextBuilder {
        &self.0
    }
}

impl DerefMut for SslConnectorBuilder {
    fn deref_mut(&mut self) -> &mut SslContextBuilder {
        &mut self.0
    }
}

/// The settings of one client session before it connects: whether the
/// name is sent (Server Name Indication) and verified, and the session's
/// own, through `SslRef`'s methods.
#[derive(Debug)]
pub struct ConnectConfiguration {
    /// The session, made from the connector's context.
    ssl: Ssl,
    /// Whether the server is told the name it is asked for.
    indicate_name: bool,
    /// Whether the server's certificate is verified to name it.
    verify_hostname: bool,
}

impl ConnectConfiguration {
    /// Whether the server is told the name it is asked for (Server Name
    /// Indication); yes unless set otherwise. An address is never sent.
    pub fn set_use_server_name_indication(&mut self, indicate: bool) {
        self.indicate_name = indicate;
    }

    /// Whether the server's certificate is verified to name the domain or
    /// address connected to; yes unless set otherwise.
    ///
    /// Without it, any certificate the trusted ones vouch for is taken for
    /// any server's: a session without it is authenticated by other means,
    /// a pinned key or a verification callback of its own.
    pub fn set_verify_hostname(&mut self, verify_hostname: bool) {
        self.verify_hostname = verify_hostname;
    }

    /// `SSL_set_tlsext_host_name()` (`openssl/tls1.h`),
    /// `X509_VERIFY_PARAM_set1_host()`, `X509_VERIFY_PARAM_set1_ip()`
    /// (`openssl/x509_vfy.h`) and `SSL_connect()` (`openssl/ssl.h`): a client's
    /// TLS session over `stream`, its handshake made, with `domain` the name
    /// the server is asked for (where it is not an address) and the certificate
    /// verified by, as configured.
    ///
    /// # Errors
    ///
    /// [`Unfinished`], where the name cannot be set (a NUL in it), or the
    /// handshake did not finish.
    #[doc(alias = "SSL_set_tlsext_host_name")]
    #[doc(alias = "X509_VERIFY_PARAM_set1_host")]
    #[doc(alias = "X509_VERIFY_PARAM_set1_ip")]
    #[doc(alias = "SSL_connect")]
    pub fn connect<S>(self, domain: &str, stream: S) -> Result<SslStream<S>, Unfinished<S>>
    where
        S: Read + Write,
    {
        self.into_ssl(domain)?.connect(stream)
    }

    /// `SSL_set_tlsext_host_name()` (`openssl/tls1.h`),
    /// `X509_VERIFY_PARAM_set_hostflags()`, `X509_VERIFY_PARAM_set1_host()` and
    /// `X509_VERIFY_PARAM_set1_ip()` (`openssl/x509_vfy.h`): the session,
    /// configured to ask for `domain` and verify it as configured, its
    /// handshake not begun: for a stream that does not wait, over which
    /// [`SslStream::connect`] makes it a step at a time. A name is matched
    /// against the certificate's subject alternative names alone, never its
    /// subject's Common Name, and a wildcard only as a whole left-most label
    /// (RFC 9525 sections 2 and 6.3); an address against its addresses.
    ///
    /// # Errors
    ///
    /// OpenSSL's, where the name cannot be set (a NUL in it).
    #[doc(alias = "SSL_set_tlsext_host_name")]
    #[doc(alias = "X509_VERIFY_PARAM_set_hostflags")]
    #[doc(alias = "X509_VERIFY_PARAM_set1_host")]
    #[doc(alias = "X509_VERIFY_PARAM_set1_ip")]
    pub fn into_ssl(mut self, domain: &str) -> Result<Ssl, ErrorStack> {
        let address = domain.parse::<IpAddr>().ok();
        if self.indicate_name && address.is_none() {
            self.ssl.set_hostname(domain)?;
        }
        if self.verify_hostname {
            let parameters = self.ssl.param_mut();
            match address {
                Some(address) => parameters.set_ip(address)?,
                None => parameters.set_host(domain)?,
            }
        }
        Ok(self.ssl)
    }
}

impl Deref for ConnectConfiguration {
    type Target = SslRef;

    fn deref(&self) -> &SslRef {
        &self.ssl
    }
}

impl DerefMut for ConnectConfiguration {
    fn deref_mut(&mut self) -> &mut SslRef {
        &mut self.ssl
    }
}

/// A server's context for TLS, after Mozilla's server-side
/// recommendations, version 5.
#[derive(Debug)]
pub struct SslAcceptor(SslContext);

impl SslAcceptor {
    /// `SSL_CTX_new()`, `SSL_CTX_set_options()`,
    /// `SSL_CTX_set_min_proto_version()` and `SSL_CTX_set_ciphersuites()`
    /// (`openssl/ssl.h`): a builder of an acceptor in the modern configuration:
    /// TLS 1.3 alone.
    ///
    /// # Errors
    ///
    /// OpenSSL's, where it refuses to make the context or one setting.
    #[doc(alias = "SSL_CTX_new")]
    #[doc(alias = "SSL_CTX_set_options")]
    #[doc(alias = "SSL_CTX_set_min_proto_version")]
    #[doc(alias = "SSL_CTX_set_ciphersuites")]
    pub fn mozilla_modern_v5(method: SslMethod) -> Result<SslAcceptorBuilder, ErrorStack> {
        let mut context = context(method)?;
        context.set_min_proto_version(Some(SslVersion::TLS1_3))?;
        context.set_ciphersuites(TLS13_SUITES)?;
        Ok(SslAcceptorBuilder(context))
    }

    /// `SSL_new()`, `SSL_set_bio()` and `SSL_accept()` (`openssl/ssl.h`): a
    /// server's TLS session over `stream`, its handshake made.
    ///
    /// # Errors
    ///
    /// [`Unfinished`], where the session could not be set up or its
    /// handshake did not finish.
    #[doc(alias = "SSL_new")]
    #[doc(alias = "SSL_set_bio")]
    #[doc(alias = "SSL_accept")]
    pub fn accept<S>(&self, stream: S) -> Result<SslStream<S>, Unfinished<S>>
    where
        S: Read + Write,
    {
        Ssl::new(&self.0)?.accept(stream)
    }

    /// The context the acceptor makes its sessions from.
    #[must_use]
    pub fn context(&self) -> &SslContextRef {
        &self.0
    }
}

/// A builder of an [`SslAcceptor`]: its context, changed through
/// `SslContextBuilder`'s methods.
#[derive(Debug)]
pub struct SslAcceptorBuilder(SslContextBuilder);

impl SslAcceptorBuilder {
    /// The acceptor of this context.
    #[must_use]
    pub fn build(self) -> SslAcceptor {
        SslAcceptor(self.0.build())
    }
}

impl Deref for SslAcceptorBuilder {
    type Target = SslContextBuilder;

    fn deref(&self) -> &SslContextBuilder {
        &self.0
    }
}

impl DerefMut for SslAcceptorBuilder {
    fn deref_mut(&mut self) -> &mut SslContextBuilder {
        &mut self.0
    }
}
