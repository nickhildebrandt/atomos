// SPDX-License-Identifier: Apache-2.0

//! The buffers a rule of the carried set inspects, each by the sticky
//! buffer's keyword that names it in Suricata 8's rule language, and the
//! bytes a flow puts in one (roadmap M5.258; the census of the ownids
//! study, strand B).

use crate::Direction;

/// A buffer a rule inspects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Buffer {
    /// A request's method (`http.method`).
    HttpMethod,
    /// A request's target, normalized as its server reads it (`http.uri`).
    HttpUri,
    /// A request's target as it came (`http.uri.raw`).
    HttpUriRaw,
    /// A message's version (`http.protocol`).
    HttpProtocol,
    /// A request's line (`http.request_line`).
    HttpRequestLine,
    /// The host a request is for, lower-case, without its port
    /// (`http.host`).
    HttpHost,
    /// A request's `Host` field as it came (`http.host.raw`).
    HttpHostRaw,
    /// `User-Agent` (`http.user_agent`).
    HttpUserAgent,
    /// A message's fields, each `name: value` and a line end
    /// (`http.header`).
    HttpHeader,
    /// A message's fields after its start line as they came
    /// (`http.header.raw`).
    HttpHeaderRaw,
    /// A message's fields' names, each after a line end, and an empty line
    /// last (`http.header_names`).
    HttpHeaderNames,
    /// A request's `Cookie` or a response's `Set-Cookie` (`http.cookie`).
    HttpCookie,
    /// `Content-Type` (`http.content_type`).
    HttpContentType,
    /// `Content-Length` (`http.content_len`).
    HttpContentLen,
    /// `Referer` (`http.referer`).
    HttpReferer,
    /// `Accept` (`http.accept`).
    HttpAccept,
    /// `Accept-Encoding` (`http.accept_enc`).
    HttpAcceptEnc,
    /// `Accept-Language` (`http.accept_lang`).
    HttpAcceptLang,
    /// `Connection` (`http.connection`).
    HttpConnection,
    /// A message's start line and fields as they came (`http.start`).
    HttpStart,
    /// One field of a request, `name: value`; one buffer each
    /// (`http.request_header`).
    HttpRequestHeader,
    /// One field of a response, `name: value`; one buffer each
    /// (`http.response_header`).
    HttpResponseHeader,
    /// A request's content, its chunks joined (`http.request_body`).
    HttpRequestBody,
    /// A response's status code, three digits (`http.stat_code`).
    HttpStatusCode,
    /// A response's reason phrase (`http.stat_msg`).
    HttpStatusMessage,
    /// A response's status line (`http.response_line`).
    HttpResponseLine,
    /// `Server` (`http.server`).
    HttpServer,
    /// `Location` (`http.location`).
    HttpLocation,
    /// A response's content, its chunks joined and its content coding
    /// decoded (`http.response_body`).
    HttpResponseBody,
    /// A file a message carries: a response's content decoded
    /// (`file.data`).
    FileData,
    /// A question's name (`dns.query`); one buffer each.
    DnsQuery,
    /// The server a client's hello names (`tls.sni`).
    TlsSni,
    /// A certificate's subject (`tls.cert_subject`).
    TlsCertSubject,
    /// A certificate's issuer (`tls.cert_issuer`).
    TlsCertIssuer,
    /// A certificate's serial (`tls.cert_serial`).
    TlsCertSerial,
    /// A certificate's DER bytes (`tls.certs`); one buffer each.
    TlsCerts,
    /// A protocol a client offers by ALPN (`tls.alpn`); one buffer each.
    TlsAlpn,
    /// A client's hello's JA3 string (`ja3.string`).
    Ja3String,
    /// A server's hello's JA3S string (`ja3s.string`).
    Ja3sString,
    /// A client's hello's JA4 fingerprint (`ja4.hash`).
    Ja4Hash,
}

impl Buffer {
    /// The sticky buffer's keyword.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::HttpMethod => "http.method",
            Self::HttpUri => "http.uri",
            Self::HttpUriRaw => "http.uri.raw",
            Self::HttpProtocol => "http.protocol",
            Self::HttpRequestLine => "http.request_line",
            Self::HttpHost => "http.host",
            Self::HttpHostRaw => "http.host.raw",
            Self::HttpUserAgent => "http.user_agent",
            Self::HttpHeader => "http.header",
            Self::HttpHeaderRaw => "http.header.raw",
            Self::HttpHeaderNames => "http.header_names",
            Self::HttpCookie => "http.cookie",
            Self::HttpContentType => "http.content_type",
            Self::HttpContentLen => "http.content_len",
            Self::HttpReferer => "http.referer",
            Self::HttpAccept => "http.accept",
            Self::HttpAcceptEnc => "http.accept_enc",
            Self::HttpAcceptLang => "http.accept_lang",
            Self::HttpConnection => "http.connection",
            Self::HttpStart => "http.start",
            Self::HttpRequestHeader => "http.request_header",
            Self::HttpResponseHeader => "http.response_header",
            Self::HttpRequestBody => "http.request_body",
            Self::HttpStatusCode => "http.stat_code",
            Self::HttpStatusMessage => "http.stat_msg",
            Self::HttpResponseLine => "http.response_line",
            Self::HttpServer => "http.server",
            Self::HttpLocation => "http.location",
            Self::HttpResponseBody => "http.response_body",
            Self::FileData => "file.data",
            Self::DnsQuery => "dns.query",
            Self::TlsSni => "tls.sni",
            Self::TlsCertSubject => "tls.cert_subject",
            Self::TlsCertIssuer => "tls.cert_issuer",
            Self::TlsCertSerial => "tls.cert_serial",
            Self::TlsCerts => "tls.certs",
            Self::TlsAlpn => "tls.alpn",
            Self::Ja3String => "ja3.string",
            Self::Ja3sString => "ja3s.string",
            Self::Ja4Hash => "ja4.hash",
        }
    }
}

/// The bytes of one buffer, of one transaction of a flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inspected {
    /// The transaction: an HTTP exchange's number, a DNS message's order in
    /// its flow, 0 for a TLS handshake.
    pub transaction: u64,
    /// Which way the bytes went.
    pub direction: Direction,
    /// Which buffer.
    pub buffer: Buffer,
    /// Its bytes.
    pub bytes: Vec<u8>,
}
