// SPDX-License-Identifier: Apache-2.0

//! An organisation's own TAXII 2.1 collection (roadmap M5.175, Q7 of the
//! security interfaces): where it is and how it is asked.
//!
//! A collection is named by its URL, the resource OASIS TAXII 2.1 section
//! 5.2 gives it: its API root, `collections/` and its id, an RFC 4122 UUID,
//! `https://cti.example.org/taxii2/api1/collections/<id>/`. TAXII is spoken
//! over HTTPS alone (section 1.6.4), and so is every feed: an address of
//! another scheme is refused, as one of IPv6, which is off on every atomos
//! machine. Its indicators are asked at `objects/`, filtered to indicators
//! (`match[type]=indicator`, section 3.4.1) and, where the server says it
//! has more, page after page with the `next` it named (section 3.7).
//!
//! It is asked with the media type TAXII 2.1 names (section 1.6.8) and
//! HTTP Basic authentication (RFC 7617), which every TAXII server supports
//! (section 1.6.8.1): the credentials, `<user>:<password>`, are one entry of
//! the project's vault, given the fetcher as its credential
//! [`CREDENTIAL`] -- a secret, wiped when it goes and never printed
//! (decision 0156).

use std::fmt::{self, Write as _};
use std::net::Ipv4Addr;

use atomos_secret::SecretString;

/// The credential the collection's credentials reach the fetcher as, in
/// the directory systemd names in `$CREDENTIALS_DIRECTORY`.
pub const CREDENTIAL: &str = "collection_key";

/// The media type of TAXII 2.1's answers, which every request accepts
/// (section 1.6.8).
pub const MEDIA_TYPE: &str = "application/taxii+json;version=2.1";

/// The most pages one version of a collection is asked in: a server that
/// says it has more without end is stopped long before the machine is. A
/// thousand pages of a hundred indicators each are twice the most a
/// collection may list ([`crate::feed::Feed::most`]).
pub const MOST_PAGES: usize = 1000;

/// The most one page of the collection may weigh. A page is read whole,
/// and its JSON takes several times its bytes in memory -- a page of small
/// values up to some thirty times -- which the fetcher's 512 MiB has to
/// hold; a server's page of a thousand indicators weighs half a megabyte.
pub const HEAVIEST_PAGE: u64 = 8 << 20;

/// How a page after the first is asked (TAXII 2.1, section 3.7): by the
/// `next` the page before named, or -- where it said there is more and
/// named none -- after the moment the last object of the page before was
/// added, as the server said it (`X-TAXII-Date-Added-Last`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Continued {
    /// By the page before's `next`.
    Next(String),
    /// After the page before's last object was added.
    AddedAfter(String),
}

/// A collection, by its URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Collection {
    /// Its URL, as written: `https://`, its host, its port where it names
    /// one, its API root's path, `collections/`, its id and `/`.
    url: String,
    /// Its host, in lower case: a name, or an IPv4 address.
    host: String,
    /// Where its id begins in [`Collection::url`].
    id_at: usize,
}

impl Collection {
    /// Its URL.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Its host: a name, or an IPv4 address.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Its host's address, where the URL names it by its address.
    #[must_use]
    pub fn address(&self) -> Option<Ipv4Addr> {
        self.host.parse().ok()
    }

    /// Its id, the UUID its API root knows it by.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.url[self.id_at..self.url.len() - 1]
    }

    /// Its API root: the URL before `collections/`.
    #[must_use]
    pub fn api_root(&self) -> &str {
        &self.url[..self.id_at - "collections/".len()]
    }

    /// Where its indicators are asked: `objects/`, filtered to indicators,
    /// and where a page after the first is asked, as the page before said
    /// ([`Continued`]) -- the value encoded, as a query's is (RFC 3986,
    /// section 3.4).
    #[must_use]
    pub fn objects(&self, continued: Option<&Continued>) -> String {
        let mut url = format!("{}objects/?match%5Btype%5D=indicator", self.url);
        let (parameter, value) = match continued {
            None => return url,
            Some(Continued::Next(next)) => ("next", next),
            Some(Continued::AddedAfter(moment)) => ("added_after", moment),
        };
        let _ = write!(
            url,
            "&{parameter}={}",
            atomos_uri::percent::write(value.as_bytes(), atomos_uri::percent::UNRESERVED)
        );
        url
    }
}

impl fmt::Display for Collection {
    /// As a line names it: its id at its API root.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "the TAXII 2.1 collection {} at {}",
            self.id(),
            self.api_root()
        )
    }
}

/// Why a URL is no TAXII 2.1 collection's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Not HTTPS.
    #[error("it is not of HTTPS, which TAXII 2.1 is spoken over alone")]
    Scheme,
    /// No host atomos can reach.
    #[error("its host is no name and no IPv4 address")]
    Host,
    /// A port that is no number from 1 to 65535.
    #[error("its port is no number from 1 to 65535")]
    Port,
    /// No path of an API root's collection.
    #[error(
        "its path is no API root's collection: `/<api root>/collections/<UUID>/`, the UUID in \
         lower case, and nothing after it"
    )]
    Path,
}

/// The longest URL taken: a host of 253 characters, a port, an API root's
/// path and an id, with room to spare.
const LONGEST: usize = 1024;

/// `text` as a collection's URL.
///
/// # Errors
///
/// [`Error`] where it is not HTTPS, names no host of a name or an IPv4
/// address, a port that is no number from 1 to 65535, or ends otherwise than
/// `collections/<UUID>/` -- or holds a query, a fragment, a user's part, or
/// anything but the characters of a path.
pub fn read(text: &str) -> Result<Collection, Error> {
    let rest = text.strip_prefix("https://").ok_or(Error::Scheme)?;
    if text.len() > LONGEST {
        return Err(Error::Path);
    }
    let (authority, path) = rest.split_at(rest.find('/').ok_or(Error::Path)?);
    if authority.starts_with('[') {
        return Err(Error::Host);
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    if let Some(port) = port
        && (port.is_empty()
            || !port.bytes().all(|byte| byte.is_ascii_digit())
            || !port.parse::<u16>().is_ok_and(|port| port > 0))
    {
        return Err(Error::Port);
    }
    let host = host.to_ascii_lowercase();
    if host.parse::<Ipv4Addr>().is_err() && !named(&host) {
        return Err(Error::Host);
    }
    // A path's characters (RFC 3986 section 3.3): its segments' and `/`,
    // each `%` an escape of two hexadecimal digits, as the one decoder
    // holds it (decision 0366).
    if !path
        .bytes()
        .all(|byte| atomos_uri::percent::SEGMENT.contains(byte) || matches!(byte, b'/' | b'%'))
        || atomos_uri::percent::read(path.as_bytes()).is_err()
        || path.contains("//")
    {
        return Err(Error::Path);
    }
    let id = path
        .strip_suffix('/')
        .and_then(|path| path.rsplit_once("/collections/"))
        .map(|(_, id)| id)
        .filter(|id| uuid(id))
        .ok_or(Error::Path)?;
    Ok(Collection {
        url: text[..8].to_owned() + &rest[..authority.len()].to_ascii_lowercase() + path,
        host,
        id_at: text.len() - id.len() - 1,
    })
}

/// Whether `host` is a name of letters, digits, hyphens and underscores, in
/// labels of 1 to 63, 253 at most in all.
fn named(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
}

/// Whether `text` is an RFC 4122 UUID in lower case.
fn uuid(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte),
        })
}

/// The longest credentials taken.
const LONGEST_CREDENTIALS: usize = 1024;

/// Why a text is no credentials of HTTP Basic. It never holds the text,
/// which is a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "the collection's credentials are `<user>:<password>` (RFC 7617), of 3 to 1024 characters \
     and no control character, and the ones given are not"
)]
pub struct NoCredentials;

/// `text`, the collection's credentials, the white space around them taken
/// away and checked: a user, a colon and a password, as RFC 7617 writes
/// them, with no control character -- as the request's `Authorization`
/// says them (`Basic`, base64). A secret, wiped when it goes and never
/// printed (decision 0156).
///
/// # Errors
///
/// [`NoCredentials`] where they are not.
pub fn authorization(text: &str) -> Result<SecretString, NoCredentials> {
    /// HTTP Basic's scheme, as the header names it (RFC 7617).
    const BASIC: &str = "Basic ";
    let text = text.trim();
    let well_formed = (3..=LONGEST_CREDENTIALS).contains(&text.len())
        && text
            .split_once(':')
            .is_some_and(|(user, password)| !user.is_empty() && !password.is_empty())
        && !text.chars().any(char::is_control);
    if !well_formed {
        return Err(NoCredentials);
    }
    // Each text that holds the credentials in a secret's box, wiped when it
    // goes: the base64 first, then the header of the size it needs.
    let encoded = SecretString::from(atomos_cryptography::base64::encode(text.as_bytes()));
    let mut header = String::with_capacity(BASIC.len() + encoded.expose_secret().len());
    header.push_str(BASIC);
    header.push_str(encoded.expose_secret());
    Ok(SecretString::from(header))
}

#[cfg(test)]
mod tests {
    use super::{Continued, Error, NoCredentials, authorization, read};

    const ID: &str = "91a7b528-80eb-42ed-a74d-c6fbd5a26116";

    #[test]
    fn a_collection_s_url_names_its_api_root_its_id_and_where_its_objects_are() {
        let collection = read(&format!(
            "https://CTI.Example.org:8443/taxii2/api1/collections/{ID}/"
        ))
        .expect("a collection");
        assert_eq!(
            collection.url(),
            format!("https://cti.example.org:8443/taxii2/api1/collections/{ID}/")
        );
        assert_eq!(collection.host(), "cti.example.org");
        assert_eq!(collection.address(), None);
        assert_eq!(collection.id(), ID);
        assert_eq!(
            collection.api_root(),
            "https://cti.example.org:8443/taxii2/api1/"
        );
        assert_eq!(
            collection.to_string(),
            format!("the TAXII 2.1 collection {ID} at https://cti.example.org:8443/taxii2/api1/")
        );
        assert_eq!(
            collection.objects(None),
            format!(
                "https://cti.example.org:8443/taxii2/api1/collections/{ID}/objects/\
                 ?match%5Btype%5D=indicator"
            )
        );
        assert!(
            collection
                .objects(Some(&Continued::Next("a b&c=1~".to_owned())))
                .ends_with("/objects/?match%5Btype%5D=indicator&next=a%20b%26c%3D1~")
        );
        assert!(
            collection
                .objects(Some(&Continued::AddedAfter(
                    "2026-12-23T00:00:01.000Z".to_owned()
                )))
                .ends_with(
                    "/objects/?match%5Btype%5D=indicator&added_after=2026-12-23T00%3A00%3A01.000Z"
                )
        );
        // An escape, in either case, and every character a segment holds
        // bare (RFC 3986 section 3.3).
        let escaped =
            format!("https://cti.example/api%201;v=2:@!$&'()*+,~%c3%a9/collections/{ID}/");
        assert_eq!(
            read(&escaped).map(|collection| collection.url().to_owned()),
            Ok(escaped.clone())
        );
        let addressed =
            read(&format!("https://192.0.2.7/collections/{ID}/")).expect("a collection");
        assert_eq!(addressed.address(), Some([192, 0, 2, 7].into()));
        assert_eq!(addressed.api_root(), "https://192.0.2.7/");
    }

    #[test]
    fn a_url_that_is_no_collection_s_is_refused_with_why() {
        for (text, error) in [
            (
                format!("http://cti.example/collections/{ID}/"),
                Error::Scheme,
            ),
            (
                format!("https://[2001:db8::1]/collections/{ID}/"),
                Error::Host,
            ),
            (
                format!("https://user@cti.example/collections/{ID}/"),
                Error::Host,
            ),
            (
                format!("https://cti..example/collections/{ID}/"),
                Error::Host,
            ),
            (format!("https:///collections/{ID}/"), Error::Host),
            (
                format!("https://cti.example:0/collections/{ID}/"),
                Error::Port,
            ),
            (
                format!("https://cti.example:/collections/{ID}/"),
                Error::Port,
            ),
            (
                format!("https://cti.example:99999/collections/{ID}/"),
                Error::Port,
            ),
            (
                format!("https://cti.example:+1/collections/{ID}/"),
                Error::Port,
            ),
            ("https://cti.example".to_owned(), Error::Path),
            (format!("https://cti.example/collections/{ID}"), Error::Path),
            (
                format!("https://cti.example/collections/{ID}/objects/"),
                Error::Path,
            ),
            (
                format!("https://cti.example/collections/{ID}/?a=1"),
                Error::Path,
            ),
            (
                format!("https://cti.example/a b/collections/{ID}/"),
                Error::Path,
            ),
            (
                format!("https://cti.example//collections/{ID}/"),
                Error::Path,
            ),
            // A `%` is an escape of two hexadecimal digits (RFC 3986
            // section 2.1), never a character of its own.
            (
                format!("https://cti.example/a%/collections/{ID}/"),
                Error::Path,
            ),
            (
                format!("https://cti.example/a%zz/collections/{ID}/"),
                Error::Path,
            ),
            (
                format!("https://cti.example/a%4/collections/{ID}/"),
                Error::Path,
            ),
            (
                format!("https://cti.example/collections/{}/", ID.to_uppercase()),
                Error::Path,
            ),
            ("https://cti.example/collections/1/".to_owned(), Error::Path),
            (
                format!("https://cti.example/{}/collections/{ID}/", "a".repeat(1024)),
                Error::Path,
            ),
        ] {
            assert_eq!(read(&text), Err(error), "{text}");
            assert_ne!(error.to_string(), "");
        }
    }

    #[test]
    fn credentials_are_sent_as_http_basic_says_and_never_said() {
        let sent = authorization(" atomos:open sesame\n").expect("credentials");
        // RFC 7617, section 2's own example's form: base64 of user:password.
        assert_eq!(sent.expose_secret(), "Basic YXRvbW9zOm9wZW4gc2VzYW1l");
        assert_eq!(format!("{sent:?}"), "SecretBox<str>(withheld)");
        for text in [
            "",
            "atomos",
            ":password",
            "atomos:",
            "a:b\u{7}c",
            &"a:".repeat(600),
        ] {
            assert_eq!(authorization(text).err(), Some(NoCredentials), "{text:?}");
        }
        assert!(!NoCredentials.to_string().contains("sesame"));
    }
}
