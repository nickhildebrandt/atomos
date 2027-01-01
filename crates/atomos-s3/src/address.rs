// SPDX-License-Identifier: Apache-2.0

//! Follows `s3s`: `crates/s3s/src/host.rs`, `crates/s3s/src/path.rs`; the path
//! split before it is decoded, and no host taken for a bucket's name.
//!
//! What a request addresses -- the service, a bucket, or an object of a
//! bucket -- read from its `Host` and its path, path-style
//! (`/<bucket>/<key>`) and virtual-hosted (`<bucket>.<domain>/<key>`). A
//! `Host` given twice is refused, as s3s pull request 942 refuses it, and a
//! key is held to the 1,024 bytes s3s pull request 904 pins.
//!
//! The path is the request target's path as it came, percent-encoded: the
//! service hands it on before it decodes anything (an absolute-form target
//! is the service layer's to refuse before this is asked). The bucket is
//! read from the path as written -- a bucket name holds nothing that needs
//! encoding -- and the key is decoded exactly once, so that `%2F` in a key
//! is a slash of the key and never ends the bucket, and `%252F` is the key
//! `%2F`.
//!
//! What changed against upstream, and why:
//!
//! - The path is split before it is decoded, where upstream decoded the
//!   whole path first, so that an encoded slash moved a bucket's end.
//! - No "CNAME" reading: a host that is no configured domain and no
//!   bucket under one addresses path-style, where upstream took such a
//!   host for a bucket's name -- a bucket chosen by whatever name a client
//!   or a resolver put in `Host`.
//! - The bucket's name is held to S3's rules in full: its reserved
//!   prefixes and suffixes too.
//! - A key that is not UTF-8 once decoded, or holds a broken escape, is
//!   refused, where upstream's decoder was the caller's.

use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use atomos_http::Fields;
use atomos_uri::{Authority, Host, percent};

/// The longest key S3 stores, in bytes of UTF-8.
pub const LONGEST_KEY: usize = 1024;

/// The longest bucket name, in characters.
const LONGEST_BUCKET: usize = 63;

/// The shortest bucket name.
const SHORTEST_BUCKET: usize = 3;

/// Prefixes S3 reserves, which no bucket's name begins with.
const RESERVED_PREFIXES: [&str; 3] = ["xn--", "sthree-", "amzn-s3-demo-"];

/// Suffixes S3 reserves, which no bucket's name ends with.
const RESERVED_SUFFIXES: [&str; 5] = ["-s3alias", "--ol-s3", ".mrap", "--x-s3", "--table-s3"];

/// What a request addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Address {
    /// The service itself: `ListBuckets`.
    Service,
    /// A bucket.
    Bucket(Bucket),
    /// An object of a bucket.
    Object(Bucket, Key),
}

atomos_error::error! {
    /// Why a request's address cannot be read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// `Host` given more than once (s3s pull request 942).
        #[error("the request gives Host more than once")]
        DuplicateHost,
        /// A `Host` that is no host name, or not of visible ASCII.
        #[error("the request's Host is no host name")]
        Host,
        /// A `Host` that is no authority (RFC 3986 section 3.2), as atomos-uri's
        /// one reader of an authority refused it.
        #[error("the request's Host is no host and port")]
        Authority(#[source] atomos_uri::Error),
        /// A path that does not begin with `/`.
        #[error("the request's path does not begin with a slash")]
        Path,
        /// A bucket's name S3's rules do not allow.
        #[error("the bucket's name is not one S3 allows")]
        BucketName,
        /// A key with a `%` not followed by two hexadecimal digits.
        #[error("the object's key has a broken percent escape")]
        Escape,
        /// A key that is not UTF-8 once decoded.
        #[error("the object's key is not UTF-8")]
        Utf8,
        /// An empty key.
        #[error("the object's key is empty")]
        EmptyKey,
        /// A key longer than [`LONGEST_KEY`] bytes.
        #[error("the object's key is longer than the {LONGEST_KEY} bytes S3 stores")]
        LongKey,
        /// A domain the service is configured with that is no host name.
        #[error("the domain is no host name")]
        Domain,
    }
}

/// A bucket's name, held to S3's rules for general purpose buckets: 3 to
/// 63 characters of lower-case letters, digits, `.` and `-`, beginning and
/// ending with a letter or a digit, no two dots together, not an IPv4
/// address, and none of S3's reserved prefixes and suffixes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Bucket(String);

impl Bucket {
    /// The name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Bucket {
    /// The name, as it is.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for Bucket {
    type Err = Error;

    /// A name held to S3's rules.
    fn from_str(name: &str) -> Result<Self, Error> {
        let bytes = name.as_bytes();
        let edge = |byte: Option<&u8>| {
            byte.is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        };
        let allowed = (SHORTEST_BUCKET..=LONGEST_BUCKET).contains(&name.len())
            && bytes.iter().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'.' || *byte == b'-'
            })
            && edge(bytes.first())
            && edge(bytes.last())
            && !name.contains("..")
            && name.parse::<Ipv4Addr>().is_err()
            && !RESERVED_PREFIXES
                .iter()
                .any(|prefix| name.starts_with(prefix))
            && !RESERVED_SUFFIXES
                .iter()
                .any(|suffix| name.ends_with(suffix));
        if allowed {
            Ok(Self(name.to_owned()))
        } else {
            Err(Error::BucketName)
        }
    }
}

/// An object's key: UTF-8, from one to [`LONGEST_KEY`] bytes. What a store
/// can hold of it beyond that -- a segment `..`, a NUL -- is the store's to
/// judge.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key(String);

impl Key {
    /// The key.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Key {
    /// The key, as it is: not escaped for a terminal or a path.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for Key {
    type Err = Error;

    /// A key of one to [`LONGEST_KEY`] bytes; an empty text is no key.
    fn from_str(text: &str) -> Result<Self, Error> {
        if text.len() > LONGEST_KEY {
            return Err(Error::LongKey);
        }
        if text.is_empty() {
            return Err(Error::EmptyKey);
        }
        Ok(Self(text.to_owned()))
    }
}

/// A domain the service answers virtual-hosted requests under: a host
/// name by DNS's one rule ([`atomos_dns::name::host`], RFC 1123 section
/// 2.1), kept normalised, in lower case. A request whose host is
/// `<bucket>.<domain>` addresses that bucket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Domain(String);

impl FromStr for Domain {
    type Err = Error;

    /// A host name's text, without a port or a final dot.
    fn from_str(name: &str) -> Result<Self, Error> {
        atomos_dns::name::host(name)
            .map(|name| Self(name.normalised()))
            .map_err(|_| Error::Domain)
    }
}

/// The request's one `Host`, if it has one: its fields' `Host`, named in
/// any case.
///
/// # Errors
///
/// [`Error::DuplicateHost`] where it has more than one (s3s pull request
/// 942), and
/// [`Error::Host`] where its value is not of visible ASCII.
pub fn host(fields: &Fields) -> Result<Option<&str>, Error> {
    let mut all = fields.all("host");
    let Some(first) = all.next() else {
        return Ok(None);
    };
    if all.next().is_some() {
        return Err(Error::DuplicateHost);
    }
    // A field's value holds no control but a tab: visible ASCII is ASCII.
    match std::str::from_utf8(first) {
        Ok(text) if text.is_ascii() => Ok(Some(text)),
        _ => Err(Error::Host),
    }
}

/// What a request addresses, from its `Host` -- [`host`]'s, if any -- and
/// its path as it came, percent-encoded. A host of the form
/// `<bucket>.<domain>` for one of `domains` addresses that bucket, and the
/// whole path is the key; any other host -- a domain itself, an address,
/// a name the service does not answer under -- addresses path-style, and
/// the path's first segment is the bucket. The host is compared without
/// regard to case and without its port.
///
/// # Errors
///
/// [`Error`]: a host that is no host name, a path without its leading
/// slash, a bucket name S3 does not allow, and a key with a broken escape,
/// not UTF-8, or too long.
pub fn read(host: Option<&str>, path: &str, domains: &[Domain]) -> Result<Address, Error> {
    let path = path.strip_prefix('/').ok_or(Error::Path)?;
    let hosted_bucket = match host {
        Some(value) => hosted(value)?.and_then(|name| under(&name, domains)),
        None => None,
    };
    if let Some(bucket) = hosted_bucket {
        return addressed(&bucket, path);
    }
    match path.split_once('/') {
        None if path.is_empty() => Ok(Address::Service),
        None => addressed(path, ""),
        Some((bucket, key)) => addressed(bucket, key),
    }
}

/// The bucket `name` names under one of `domains`: `<bucket>.<domain>`.
/// Where it is under two, one a subdomain of the other, the longer domain
/// is the one meant.
fn under(name: &str, domains: &[Domain]) -> Option<String> {
    domains
        .iter()
        .filter_map(|domain| name.strip_suffix(domain.0.as_str())?.strip_suffix('.'))
        .min_by_key(|bucket| bucket.len())
        .map(str::to_owned)
}

/// The name a `Host` value names, read by atomos-uri's one reader of an
/// authority: in lower case, without its port and a trailing dot, or an
/// IPv4 address; `None` for an IPv6 address, which names no bucket. A
/// name with a `_`, no host, and a user's part (RFC 9110 section 7.2) are
/// refused.
fn hosted(value: &str) -> Result<Option<String>, Error> {
    let authority = Authority::read(value).map_err(Error::Authority)?;
    match (authority.userinfo(), authority.host()) {
        (None, Some(Host::V6(_))) => Ok(None),
        (None, Some(host)) if !host.bare().contains('_') => Ok(Some(host.bare())),
        _ => Err(Error::Host),
    }
}

/// The bucket `bucket` and, where `key` is not empty, its object `key`
/// decoded once.
fn addressed(bucket: &str, key: &str) -> Result<Address, Error> {
    let bucket = bucket.parse::<Bucket>()?;
    if key.is_empty() {
        return Ok(Address::Bucket(bucket));
    }
    Ok(Address::Object(bucket, decoded(key)?.parse()?))
}

/// `text` with each `%` and its two hexadecimal digits the byte they name,
/// decoded once; every other byte as it is, `+` among them: the decoding
/// `SigV4`'s canonical path is made from ([`atomos_uri::percent::read`],
/// [`crate::signature::canonical_request`]), so that the key a request addresses
/// and the path it signed are the same bytes, and those bytes UTF-8.
fn decoded(text: &str) -> Result<String, Error> {
    let bytes = percent::read(text.as_bytes()).map_err(|_| Error::Escape)?;
    String::from_utf8(bytes).map_err(|_| Error::Utf8)
}

#[cfg(test)]
mod tests {
    use atomos_http::{Field, Fields};
    use atomos_uri::percent;
    use proptest::prelude::*;

    use super::{Address, Bucket, Domain, Error, Key, LONGEST_KEY, host, read};

    fn domains() -> Vec<Domain> {
        vec!["s3.example.org".parse().expect("a domain")]
    }

    fn object(bucket: &str, key: &str) -> Address {
        Address::Object(Bucket(bucket.to_owned()), Key(key.to_owned()))
    }

    /// What reading `key` in a path-style request must give, by the
    /// decoding `SigV4`'s canonical path is made from: the key as those
    /// bytes, a broken escape, or bytes that are no UTF-8.
    fn signed_reading(key: &str) -> Result<Address, Error> {
        let bytes = percent::read(key.as_bytes()).map_err(|_| Error::Escape)?;
        let text = String::from_utf8(bytes).map_err(|_| Error::Utf8)?;
        Ok(object("bkt", &text))
    }

    #[test]
    fn the_key_addressed_is_the_bytes_the_signed_path_decodes_to() {
        // Partition: plain, an escape, an encoded slash, a plus, UTF-8 of
        // two bytes, a byte that is no UTF-8, and broken escapes. Oracle:
        // the canonical path's decoding (review of s3fork1, finding 3: one
        // decoder, so that the key and the path signed never differ).
        for key in [
            "a", "a%20b", "a%2Fb", "a+b", "%C3%A4", "%FF", "%", "%4", "%GG",
        ] {
            assert_eq!(
                read(None, &format!("/bkt/{key}"), &domains()),
                signed_reading(key),
                "{key}"
            );
        }
    }

    // Partition: the three things a path-style request addresses (oracle:
    // S3's path-style requests).
    #[test]
    fn a_path_style_request_addresses_the_service_a_bucket_or_an_object() {
        let domains = domains();
        assert_eq!(
            read(Some("s3.example.org"), "/", &domains),
            Ok(Address::Service)
        );
        assert_eq!(
            read(None, "/photos", &domains),
            Ok(Address::Bucket(Bucket("photos".to_owned())))
        );
        assert_eq!(
            read(None, "/photos/", &domains),
            Ok(Address::Bucket(Bucket("photos".to_owned())))
        );
        assert_eq!(
            read(Some("127.0.0.1:9000"), "/photos/2026/a.jpg", &domains),
            Ok(object("photos", "2026/a.jpg"))
        );
    }

    // Partition: a virtual-hosted request, its host in any case and with a
    // port (oracle: S3's virtual-hosted requests).
    #[test]
    fn a_virtual_hosted_request_takes_its_bucket_from_the_host() {
        let domains = domains();
        assert_eq!(
            read(Some("Photos.S3.Example.org:443"), "/2026/a.jpg", &domains),
            Ok(object("photos", "2026/a.jpg"))
        );
        assert_eq!(
            read(Some("photos.s3.example.org"), "/", &domains),
            Ok(Address::Bucket(Bucket("photos".to_owned())))
        );
        assert_eq!(
            read(Some("my.bucket.s3.example.org"), "/k", &domains),
            Ok(object("my.bucket", "k"))
        );
    }

    // Partition: a host under no configured domain is never a bucket
    // (no "CNAME" reading).
    #[test]
    fn a_host_under_no_configured_domain_addresses_path_style() {
        let domains = domains();
        assert_eq!(
            read(Some("photos.elsewhere.org"), "/bkt/k", &domains),
            Ok(object("bkt", "k"))
        );
        // An IPv6 literal, read as one whatever its port: no bucket.
        for literal in ["[::1]:9000", "[2001:db8::1]", "[::1]:"] {
            assert_eq!(
                read(Some(literal), "/bkt/k", &domains),
                Ok(object("bkt", "k")),
                "{literal}"
            );
        }
        // An IPv4 address, an empty port and a trailing dot.
        assert_eq!(
            read(Some("192.0.2.7:9000"), "/bkt/k", &domains),
            Ok(object("bkt", "k"))
        );
        // An IPv4 address, as a backup target given by address names the
        // service: no host name (`Domain` reads the configured domains
        // alone, never a request's host), so path-style.
        assert_eq!(
            read(Some("192.0.2.10:9000"), "/bkt/k", &domains),
            Ok(object("bkt", "k"))
        );
        assert_eq!(
            read(Some("Photos.S3.Example.org.:"), "/k", &domains),
            Ok(object("photos", "k"))
        );
        assert_eq!(
            read(Some("xs3.example.org"), "/bkt/k", &domains),
            Ok(object("bkt", "k"))
        );
    }

    // Boundary: of two domains, one under the other, the longer is meant.
    #[test]
    fn of_two_nested_domains_the_longer_one_is_meant() {
        let nested: Vec<Domain> = ["example.org", "s3.example.org"]
            .iter()
            .map(|domain| domain.parse().expect("a domain"))
            .collect();
        assert_eq!(
            read(Some("bkt.s3.example.org"), "/k", &nested),
            Ok(object("bkt", "k"))
        );
        assert_eq!(
            read(Some("bkt.example.org"), "/k", &nested),
            Ok(object("bkt", "k"))
        );
    }

    // Decoding exactly once, the bucket's end never moved (oracle: RFC 3986
    // section 2.1's percent-encoding).
    #[test]
    fn the_key_is_decoded_once_and_an_encoded_slash_never_ends_the_bucket() {
        let domains = domains();
        assert_eq!(read(None, "/bkt/a%2Fb", &domains), Ok(object("bkt", "a/b")));
        assert_eq!(
            read(None, "/bkt/a%252F", &domains),
            Ok(object("bkt", "a%2F"))
        );
        assert_eq!(
            read(None, "/bkt/a+b%20c", &domains),
            Ok(object("bkt", "a+b c"))
        );
        assert_eq!(
            read(None, "/bkt/%C3%A4", &domains),
            Ok(object("bkt", "\u{e4}"))
        );
        assert_eq!(read(None, "/bkt%2Fc/k", &domains), Err(Error::BucketName));
        assert_eq!(read(None, "/bkt//k", &domains), Ok(object("bkt", "/k")));
    }

    // Partition: every refusal of a request's path or host.
    #[test]
    fn broken_escapes_keys_not_utf_8_bad_hosts_and_bad_paths_are_refused() {
        let domains = domains();
        for broken in ["/bkt/%", "/bkt/%4", "/bkt/%GG", "/bkt/%-1"] {
            assert_eq!(read(None, broken, &domains), Err(Error::Escape), "{broken}");
        }
        assert_eq!(read(None, "/bkt/%FF", &domains), Err(Error::Utf8));
        assert_eq!(read(None, "b/k", &domains), Err(Error::Path));
        assert_eq!(read(None, "", &domains), Err(Error::Path));
        for bad in ["", ":9000", "a_b.s3.example.org", "u@photos.s3.example.org"] {
            assert_eq!(
                read(Some(bad), "/bkt", &domains),
                Err(Error::Host),
                "{bad:?}"
            );
        }
        for unread in ["a b", "host:port", "h\u{e4}", "[::1", "::1"] {
            assert!(
                matches!(
                    read(Some(unread), "/bkt", &domains),
                    Err(Error::Authority(_))
                ),
                "{unread:?}"
            );
        }
        let refused = read(Some("host:port"), "/bkt", &domains).expect_err("no port");
        assert_eq!(
            atomos_error::said(&refused),
            "the request's Host is no host and port: the port \"port\" is no number from 0 \
             to 65535, at byte 5"
        );
    }

    // Boundary: a key of 1024 bytes is read, 1025 refused (s3s pull request
    // 904).
    #[test]
    fn a_key_of_the_longest_length_is_read_and_one_byte_more_is_refused() {
        let domains = domains();
        let longest = "k".repeat(LONGEST_KEY);
        assert_eq!(
            read(None, &format!("/bkt/{longest}"), &domains),
            Ok(object("bkt", &longest))
        );
        assert_eq!(
            read(None, &format!("/bkt/{longest}k"), &domains),
            Err(Error::LongKey)
        );
        // Counted once decoded: three bytes of escape are one byte of key.
        assert_eq!(
            read(
                None,
                &format!("/bkt/{}", "%41".repeat(LONGEST_KEY)),
                &domains
            ),
            Ok(object("bkt", &"A".repeat(LONGEST_KEY)))
        );
        assert_eq!("".parse::<Key>(), Err(Error::EmptyKey));
    }

    // Boundary and partition: S3's rules for a bucket's name (oracle: S3's
    // "General purpose bucket naming rules").
    #[test]
    fn a_bucket_s_name_is_held_to_every_one_of_s3_s_rules() {
        for allowed in ["abc", &"a".repeat(63), "my-bucket.2026", "1bucket", "a.b-c"] {
            assert!(allowed.parse::<Bucket>().is_ok(), "{allowed}");
        }
        for refused in [
            "ab",
            &"a".repeat(64),
            "Bucket",
            "my_bucket",
            "-abc",
            "abc-",
            ".abc",
            "abc.",
            "a..b",
            "192.168.5.4",
            "xn--abc",
            "sthree-abc",
            "amzn-s3-demo-abc",
            "abc-s3alias",
            "abc--ol-s3",
            "abc.mrap",
            "abc--x-s3",
            "abc--table-s3",
            "\u{e4}bc",
        ] {
            assert_eq!(
                refused.parse::<Bucket>(),
                Err(Error::BucketName),
                "{refused}"
            );
        }
    }

    // The domains the service is configured with.
    #[test]
    fn a_domain_is_a_host_name_kept_in_lower_case() {
        assert_eq!(
            "S3.Example.ORG".parse(),
            Ok(Domain("s3.example.org".to_owned()))
        );
        for refused in [
            "",
            "a..b",
            ".a",
            "a.",
            "a:80",
            "a_b",
            "-s3.example.org",
            // An address's text: a number last.
            "127.1",
            "192.0.2.1",
        ] {
            assert_eq!(refused.parse::<Domain>(), Err(Error::Domain), "{refused:?}");
        }
    }

    // Partition: no Host, one, one named in another case, two (s3s pull
    // request 942), two in different cases, one not of visible ASCII: no
    // UTF-8, and UTF-8 beyond ASCII.
    #[test]
    fn a_request_s_host_is_its_one_host_header() {
        let fields = |given: &[(&str, &[u8])]| {
            given
                .iter()
                .map(|(name, value)| Field::new(name, value).expect("a field"))
                .collect::<Fields>()
        };
        assert_eq!(host(&Fields::default()), Ok(None));
        assert_eq!(
            host(&fields(&[("Host", b"a.example")])),
            Ok(Some("a.example"))
        );
        assert_eq!(
            host(&fields(&[("HOST", b"a.example")])),
            Ok(Some("a.example"))
        );
        assert_eq!(
            host(&fields(&[("Host", b"a.example"), ("Host", b"b.example")])),
            Err(Error::DuplicateHost)
        );
        assert_eq!(
            host(&fields(&[("host", b"a.example"), ("Host", b"a.example")])),
            Err(Error::DuplicateHost)
        );
        assert_eq!(
            host(&fields(&[("Host", b"\xe4.example")])),
            Err(Error::Host)
        );
        assert_eq!(
            host(&fields(&[("Host", "\u{e4}.example".as_bytes())])),
            Err(Error::Host)
        );
    }

    // What the names and errors say.
    #[test]
    fn names_are_written_as_they_are_and_errors_say_their_reason() {
        let bucket: Bucket = "photos".parse().expect("a bucket");
        assert_eq!(
            (bucket.name(), bucket.to_string().as_str()),
            ("photos", "photos")
        );
        let key: Key = "a b".parse().expect("a key");
        assert_eq!((key.text(), key.to_string().as_str()), ("a b", "a b"));
        assert_eq!(
            Error::DuplicateHost.to_string(),
            "the request gives Host more than once"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        // Property: any key reads as the canonical path's decoding reads it.
        #[test]
        fn any_key_is_read_as_the_signed_path_decodes_it(key in "[a-zA-Z0-9%/+ ]{1,40}") {
            prop_assert_eq!(read(None, &format!("/bkt/{key}"), &domains()), signed_reading(&key));
        }

        // Property (metamorphic): a key encoded byte by byte and addressed
        // path-style or virtual-hosted reads as the same key.
        #[test]
        fn a_key_encoded_reads_back_as_itself_in_either_style(key in "\\PC{1,100}") {
            let encoded = key.bytes().map(|byte| format!("%{}", atomos_hexadecimal::encode_upper([byte]))).collect::<Vec<_>>().concat();
            let domains = domains();
            let expected = Ok(object("bkt", &key));
            prop_assert_eq!(read(None, &format!("/bkt/{encoded}"), &domains), expected.clone());
            prop_assert_eq!(read(Some("bkt.s3.example.org"), &format!("/{encoded}"), &domains), expected);
        }

        // Property: any host and path are read or refused, and a key read
        // is at most LONGEST_KEY bytes.
        #[test]
        fn any_host_and_path_are_read_or_refused_within_the_bounds(host in ".{0,40}", path in "/[a-z0-9%./-]{0,60}|.{0,80}") {
            if let Ok(Address::Object(_, key)) = read(Some(&host), &path, &domains()) {
                prop_assert!(!key.text().is_empty() && key.text().len() <= LONGEST_KEY);
            }
        }
    }
}
