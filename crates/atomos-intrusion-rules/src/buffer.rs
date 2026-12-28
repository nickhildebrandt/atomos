// SPDX-License-Identifier: Apache-2.0

//! The buffers a rule inspects: the packet's or stream's payload, and
//! each application layer's sticky buffer (Suricata 8, "Rules Format",
//! "Modifier Keywords"). Each has one name, its dotted one; the older
//! names of a sticky buffer (`dns_query`, `tls_sni`, `ja3_hash`,
//! `file_data`, ...) and the older content modifiers that look back
//! (`http_uri`, `http_header`, ...) read into it, so that the normal form
//! says every buffer one way.

use std::fmt;

use crate::header::Protocol;

/// A buffer of the carried set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Buffer {
    /// The packet's payload, or the reassembled stream's: what a content
    /// inspects with no buffer named, and after `pkt_data`.
    Payload,
    /// `file.data`: a file's data, the HTTP bodies among them; also
    /// `http.response_body`, which Suricata 8.0.9 inspects as this one
    /// buffer (observed in the comparison lab: its engine analysis names
    /// `file_data` for every `http.response_body` and for `pcre`'s `Q`).
    FileData,
    /// `file.magic`: the type a file's first bytes say.
    FileMagic,
    /// `base64_data`: what the last `base64_decode` decoded.
    Base64Data,
    /// `dns.query`: a DNS query's name.
    DnsQuery,
    /// `dcerpc.stub_data`: a DCE/RPC call's stub data.
    DcerpcStubData,
    /// `ssh.software`: an SSH banner's software.
    SshSoftware,
    /// `ssh.proto`: an SSH banner's protocol version.
    SshProto,
    /// `icmpv4.hdr`: the header of ICMP for IPv4.
    Icmpv4Header,
    /// `icmpv6.hdr`: the header of ICMP for IPv6.
    Icmpv6Header,
    /// `ipv6.hdr`: the IPv6 header.
    Ipv6Header,
    /// `tls.sni`: the server name a TLS client asks for.
    TlsSni,
    /// `tls.cert_subject`: the server certificate's subject.
    TlsCertSubject,
    /// `tls.cert_issuer`: the server certificate's issuer.
    TlsCertIssuer,
    /// `tls.cert_serial`: the server certificate's serial number.
    TlsCertSerial,
    /// `tls.cert_fingerprint`: the server certificate's SHA-1 fingerprint.
    TlsCertFingerprint,
    /// `tls.certs`: each certificate of the chain.
    TlsCerts,
    /// `tls.random`: the hello's random bytes.
    TlsRandom,
    /// `ja3.hash`: the client hello's JA3 hash.
    Ja3Hash,
    /// `ja3.string`: the client hello's JA3 string.
    Ja3String,
    /// `ja3s.hash`: the server hello's JA3S hash.
    Ja3sHash,
    /// `http.uri`: the request's normalised URI.
    HttpUri,
    /// `http.uri.raw`: the request's URI as sent.
    HttpUriRaw,
    /// `http.method`: the request's method.
    HttpMethod,
    /// `http.protocol`: the request's or response's protocol.
    HttpProtocol,
    /// `http.request_line`: the request's whole first line.
    HttpRequestLine,
    /// `http.response_line`: the response's whole first line.
    HttpResponseLine,
    /// `http.start`: the start line and the headers.
    HttpStart,
    /// `http.header`: the normalised headers.
    HttpHeader,
    /// `http.header.raw`: the headers as sent.
    HttpHeaderRaw,
    /// `http.header_names`: the headers' names.
    HttpHeaderNames,
    /// `http.request_header`: each request header, `name: value`.
    HttpRequestHeader,
    /// `http.response_header`: each response header, `name: value`.
    HttpResponseHeader,
    /// `http.host`: the normalised Host header.
    HttpHost,
    /// `http.host.raw`: the Host header as sent.
    HttpHostRaw,
    /// `http.user_agent`: the User-Agent header.
    HttpUserAgent,
    /// `http.cookie`: the Cookie and Set-Cookie headers.
    HttpCookie,
    /// `http.content_type`: the Content-Type header.
    HttpContentType,
    /// `http.content_len`: the Content-Length header.
    HttpContentLen,
    /// `http.connection`: the Connection header.
    HttpConnection,
    /// `http.accept`: the Accept header.
    HttpAccept,
    /// `http.accept_enc`: the Accept-Encoding header.
    HttpAcceptEnc,
    /// `http.accept_lang`: the Accept-Language header.
    HttpAcceptLang,
    /// `http.referer`: the Referer header.
    HttpReferer,
    /// `http.server`: the Server header.
    HttpServer,
    /// `http.location`: the Location header.
    HttpLocation,
    /// `http.stat_code`: the response's status code.
    HttpStatCode,
    /// `http.request_body`: the request's body.
    HttpRequestBody,
}

/// Every buffer, in the order the normal form lists them.
pub(crate) const ALL: [Buffer; 48] = [
    Buffer::Payload,
    Buffer::FileData,
    Buffer::FileMagic,
    Buffer::Base64Data,
    Buffer::DnsQuery,
    Buffer::DcerpcStubData,
    Buffer::SshSoftware,
    Buffer::SshProto,
    Buffer::Icmpv4Header,
    Buffer::Icmpv6Header,
    Buffer::Ipv6Header,
    Buffer::TlsSni,
    Buffer::TlsCertSubject,
    Buffer::TlsCertIssuer,
    Buffer::TlsCertSerial,
    Buffer::TlsCertFingerprint,
    Buffer::TlsCerts,
    Buffer::TlsRandom,
    Buffer::Ja3Hash,
    Buffer::Ja3String,
    Buffer::Ja3sHash,
    Buffer::HttpUri,
    Buffer::HttpUriRaw,
    Buffer::HttpMethod,
    Buffer::HttpProtocol,
    Buffer::HttpRequestLine,
    Buffer::HttpResponseLine,
    Buffer::HttpStart,
    Buffer::HttpHeader,
    Buffer::HttpHeaderRaw,
    Buffer::HttpHeaderNames,
    Buffer::HttpRequestHeader,
    Buffer::HttpResponseHeader,
    Buffer::HttpHost,
    Buffer::HttpHostRaw,
    Buffer::HttpUserAgent,
    Buffer::HttpCookie,
    Buffer::HttpContentType,
    Buffer::HttpContentLen,
    Buffer::HttpConnection,
    Buffer::HttpAccept,
    Buffer::HttpAcceptEnc,
    Buffer::HttpAcceptLang,
    Buffer::HttpReferer,
    Buffer::HttpServer,
    Buffer::HttpLocation,
    Buffer::HttpStatCode,
    Buffer::HttpRequestBody,
];

/// The other names of sticky buffers -- older ones, and
/// `http.response_body` -- each with the buffer it names.
const OLDER_STICKY: [(&str, Buffer); 10] = [
    ("http.response_body", Buffer::FileData),
    ("dns_query", Buffer::DnsQuery),
    ("tls_sni", Buffer::TlsSni),
    ("tls_cert_issuer", Buffer::TlsCertIssuer),
    ("tls_cert_subject", Buffer::TlsCertSubject),
    ("tls_cert_serial", Buffer::TlsCertSerial),
    ("ja3_hash", Buffer::Ja3Hash),
    ("file_data", Buffer::FileData),
    ("ssh_proto", Buffer::SshProto),
    ("http_content_type", Buffer::HttpContentType),
];

/// The older content modifiers, which put the content before them into
/// a buffer, each with that buffer (Suricata 8, "Modifier Keywords").
const LOOKING_BACK: [(&str, Buffer); 12] = [
    ("http_uri", Buffer::HttpUri),
    ("http_raw_uri", Buffer::HttpUriRaw),
    ("http_method", Buffer::HttpMethod),
    ("http_header", Buffer::HttpHeader),
    ("http_raw_header", Buffer::HttpHeaderRaw),
    ("http_cookie", Buffer::HttpCookie),
    ("http_user_agent", Buffer::HttpUserAgent),
    ("http_host", Buffer::HttpHost),
    ("http_raw_host", Buffer::HttpHostRaw),
    ("http_client_body", Buffer::HttpRequestBody),
    ("http_server_body", Buffer::FileData),
    ("http_stat_code", Buffer::HttpStatCode),
];

impl Buffer {
    /// The buffer a sticky buffer's keyword names, by its dotted name or
    /// an older one (lower case).
    #[must_use]
    pub fn sticky(name: &str) -> Option<Self> {
        ALL.into_iter()
            .find(|buffer| buffer.word() == name)
            .or_else(|| {
                OLDER_STICKY
                    .iter()
                    .find(|(known, _)| *known == name)
                    .map(|(_, buffer)| *buffer)
            })
    }

    /// The buffer an older content modifier puts the content before it
    /// into (lower case).
    #[must_use]
    pub fn looking_back(name: &str) -> Option<Self> {
        LOOKING_BACK
            .iter()
            .find(|(known, _)| *known == name)
            .map(|(_, buffer)| *buffer)
    }

    /// The buffer's one name, its sticky keyword.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Payload => "pkt_data",
            Self::FileData => "file.data",
            Self::FileMagic => "file.magic",
            Self::Base64Data => "base64_data",
            Self::DnsQuery => "dns.query",
            Self::DcerpcStubData => "dcerpc.stub_data",
            Self::SshSoftware => "ssh.software",
            Self::SshProto => "ssh.proto",
            Self::Icmpv4Header => "icmpv4.hdr",
            Self::Icmpv6Header => "icmpv6.hdr",
            Self::Ipv6Header => "ipv6.hdr",
            Self::TlsSni => "tls.sni",
            Self::TlsCertSubject => "tls.cert_subject",
            Self::TlsCertIssuer => "tls.cert_issuer",
            Self::TlsCertSerial => "tls.cert_serial",
            Self::TlsCertFingerprint => "tls.cert_fingerprint",
            Self::TlsCerts => "tls.certs",
            Self::TlsRandom => "tls.random",
            Self::Ja3Hash => "ja3.hash",
            Self::Ja3String => "ja3.string",
            Self::Ja3sHash => "ja3s.hash",
            Self::HttpUri => "http.uri",
            Self::HttpUriRaw => "http.uri.raw",
            Self::HttpMethod => "http.method",
            Self::HttpProtocol => "http.protocol",
            Self::HttpRequestLine => "http.request_line",
            Self::HttpResponseLine => "http.response_line",
            Self::HttpStart => "http.start",
            Self::HttpHeader => "http.header",
            Self::HttpHeaderRaw => "http.header.raw",
            Self::HttpHeaderNames => "http.header_names",
            Self::HttpRequestHeader => "http.request_header",
            Self::HttpResponseHeader => "http.response_header",
            Self::HttpHost => "http.host",
            Self::HttpHostRaw => "http.host.raw",
            Self::HttpUserAgent => "http.user_agent",
            Self::HttpCookie => "http.cookie",
            Self::HttpContentType => "http.content_type",
            Self::HttpContentLen => "http.content_len",
            Self::HttpConnection => "http.connection",
            Self::HttpAccept => "http.accept",
            Self::HttpAcceptEnc => "http.accept_enc",
            Self::HttpAcceptLang => "http.accept_lang",
            Self::HttpReferer => "http.referer",
            Self::HttpServer => "http.server",
            Self::HttpLocation => "http.location",
            Self::HttpStatCode => "http.stat_code",
            Self::HttpRequestBody => "http.request_body",
        }
    }

    /// Whether each occurrence of the buffer's keyword in a rule names an
    /// instance of its own, matched against any of the buffers a
    /// transaction has -- each DNS query, each header, each certificate
    /// (Suricata 8, "Multiple Buffer Matching") -- rather than the one
    /// buffer again.
    #[must_use]
    pub const fn is_multiple(self) -> bool {
        matches!(
            self,
            Self::DnsQuery
                | Self::FileData
                | Self::FileMagic
                | Self::HttpRequestHeader
                | Self::HttpResponseHeader
                | Self::TlsCerts
        )
    }

    /// The side of a transaction the buffer is of, as Suricata 8.0.9
    /// holds a rule to one: a rule with buffers of the request and of
    /// the response is refused (the comparison lab; the documentation
    /// names only its transactional rules, `=>`, outside the carried set).
    #[must_use]
    pub const fn side(self) -> Side {
        match self {
            Self::HttpUri
            | Self::HttpUriRaw
            | Self::HttpMethod
            | Self::HttpRequestLine
            | Self::HttpRequestHeader
            | Self::HttpHost
            | Self::HttpHostRaw
            | Self::HttpUserAgent
            | Self::HttpAccept
            | Self::HttpAcceptEnc
            | Self::HttpAcceptLang
            | Self::HttpReferer
            | Self::HttpRequestBody
            | Self::TlsSni
            | Self::Ja3Hash
            | Self::Ja3String => Side::Request,
            Self::HttpResponseLine
            | Self::HttpResponseHeader
            | Self::HttpServer
            | Self::HttpLocation
            | Self::HttpStatCode
            | Self::Ja3sHash => Side::Response,
            _ => Side::Either,
        }
    }

    /// The layer the buffer is of, as Suricata 8.0.9 holds a rule to it:
    /// a rule inspects one application protocol, its header's where the
    /// header names one, and a packet's header with no flow's buffer (the
    /// comparison lab; the documentation names each buffer's protocol,
    /// not the refusal). `http.start` is HTTP/1's alone, `file.data` of
    /// each protocol that carries files, `dcerpc.stub_data` DCE/RPC's,
    /// which SMB carries.
    pub(crate) const fn layer(self) -> Layer {
        match self {
            Self::Payload | Self::Base64Data => Layer::Any,
            Self::Icmpv4Header | Self::Icmpv6Header | Self::Ipv6Header => Layer::Packet,
            Self::FileMagic => Layer::Flow,
            Self::FileData => Layer::Transaction(FILES),
            Self::DnsQuery => Layer::Transaction(&[Protocol::Dns]),
            Self::DcerpcStubData => Layer::Transaction(&[Protocol::Dcerpc]),
            Self::SshSoftware | Self::SshProto => Layer::Transaction(&[Protocol::Ssh]),
            Self::TlsSni
            | Self::TlsCertSubject
            | Self::TlsCertIssuer
            | Self::TlsCertSerial
            | Self::TlsCertFingerprint
            | Self::TlsCerts
            | Self::TlsRandom
            | Self::Ja3Hash
            | Self::Ja3String
            | Self::Ja3sHash => Layer::Transaction(&[Protocol::Tls]),
            Self::HttpStart => Layer::Transaction(&[Protocol::Http1]),
            Self::HttpUri
            | Self::HttpUriRaw
            | Self::HttpMethod
            | Self::HttpProtocol
            | Self::HttpRequestLine
            | Self::HttpResponseLine
            | Self::HttpHeader
            | Self::HttpHeaderRaw
            | Self::HttpHeaderNames
            | Self::HttpRequestHeader
            | Self::HttpResponseHeader
            | Self::HttpHost
            | Self::HttpHostRaw
            | Self::HttpUserAgent
            | Self::HttpCookie
            | Self::HttpContentType
            | Self::HttpContentLen
            | Self::HttpConnection
            | Self::HttpAccept
            | Self::HttpAcceptEnc
            | Self::HttpAcceptLang
            | Self::HttpReferer
            | Self::HttpServer
            | Self::HttpLocation
            | Self::HttpStatCode
            | Self::HttpRequestBody => Layer::Transaction(HTTP),
        }
    }
}

/// HTTP's versions, whose transactions HTTP's buffers and keywords
/// inspect.
pub(crate) const HTTP: &[Protocol] = &[Protocol::Http1, Protocol::Http2];

/// The protocols that carry files, whose transactions `file.data` and
/// `filesize` inspect.
pub(crate) const FILES: &[Protocol] = &[
    Protocol::Http1,
    Protocol::Http2,
    Protocol::Smtp,
    Protocol::FtpData,
    Protocol::Smb,
];

/// The layer a buffer or a keyword is of, which holds a rule to its
/// header and to its other buffers and keywords.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Layer {
    /// A packet's or the stream's under any header: the payload, what
    /// `base64_decode` decoded.
    Any,
    /// A packet's own header: never with a flow's buffer, nor under
    /// `tcp-stream`.
    Packet,
    /// A flow's application layer of any protocol, never under `tcp-pkt`:
    /// `file.magic`.
    Flow,
    /// A transaction of one of these application protocols, never under
    /// `tcp-pkt`.
    Transaction(&'static [Protocol]),
}

/// The side of a transaction a buffer is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Side {
    /// The request's alone: HTTP's request, TLS's client hello.
    Request,
    /// The response's alone: HTTP's response, TLS's server hello.
    Response,
    /// Either's, or no transaction's.
    Either,
}

impl fmt::Display for Buffer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

#[cfg(test)]
mod tests {
    use super::{ALL, Buffer, LOOKING_BACK, OLDER_STICKY, Side};

    /// Verifies: REQ-IDS-4. Technique: exhaustive. Oracle: specification.
    /// Every buffer has one name, which reads back into it, and every
    /// older name reads into the buffer of the dotted one (Suricata 8,
    /// "Modifier Keywords"); each buffer's side of a transaction.
    #[test]
    fn every_buffer_has_one_name_and_its_older_ones_read_into_it() {
        for buffer in ALL {
            let name = buffer.to_string();
            assert_eq!(Buffer::sticky(&name), Some(buffer), "{name}");
        }
        assert_eq!(Buffer::HttpUriRaw.word(), "http.uri.raw");
        for (name, buffer) in OLDER_STICKY {
            assert_eq!(Buffer::sticky(name), Some(buffer), "{name}");
            assert_ne!(buffer.word(), name);
        }
        for (name, buffer) in LOOKING_BACK {
            assert_eq!(Buffer::looking_back(name), Some(buffer), "{name}");
            assert_eq!(Buffer::sticky(name), None, "{name}");
        }
        assert_eq!(Buffer::sticky("http.stat_msg"), None);
        assert_eq!(Buffer::looking_back("http.uri"), None);
        assert!(Buffer::TlsCerts.is_multiple());
        assert!(!Buffer::HttpHost.is_multiple());
        assert_eq!(Buffer::HttpUri.side(), Side::Request);
        assert_eq!(Buffer::HttpStatCode.side(), Side::Response);
        assert_eq!(Buffer::HttpHeader.side(), Side::Either);
    }
}
