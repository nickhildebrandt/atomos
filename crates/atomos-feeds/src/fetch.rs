// SPDX-License-Identifier: Apache-2.0

//! A feed's version fetched over HTTPS: the one client atomos has
//! ([`atomos_https::Client`]) of the fetcher's policy
//! ([`atomos_http_agent::policy::FEEDS`]), OpenSSL with the machine's own trust
//! store, HTTPS alone, over IPv4 alone -- IPv6 is off as a stack on every
//! atomos machine, and a publisher's IPv6 address is never tried --, every
//! wait bounded, and no more than [`HEAVIEST`] bytes read -- and a version
//! packed with gzip, DB-IP's, unpacked by Debian's zlib to no more than
//! [`UNPACKED`]. The client reaches any host: the catalogue names the
//! publishers, and the threat protection never refuses one
//! (`atomos_config::threats`).
//!
//! Each fetch -- of a threat feed, and of a program's list ([`answered`]) --
//! asks whether the version changed since the one kept (RFC 9110,
//! 13.1): with its entity tag (`If-None-Match`), or its date where it has no
//! tag (`If-Modified-Since`); an unchanged version is answered 304, and not
//! sent again. A publisher that answers 429 or 503 is left alone until the
//! moment its `Retry-After` names (RFC 9110, 10.2.3), or an hour where it
//! names none -- the rate limit §12 asks of every client of a service.
//!
//! A keyed feed's address holds abuse.ch's key, which is a secret: what
//! fails is said with the address as [`Feed::address`] writes it, and the
//! key taken out of whatever the client says.
//!
//! The project's own collection is asked a page at a time ([`page`]), with
//! TAXII 2.1's media type and its credentials, which travel in the
//! request's `Authorization` alone and are never said; TAXII has no
//! validators of a version, and each run asks it whole.

use std::time::Duration;

use atomos_archive_decoder::{Bounds, PRESET_MEMORY, decode};
use atomos_archive_methods::Gzip;

use crate::collection::{self, Collection};
use crate::feed::{Feed, Format, HEAVIEST, UNPACKED};
use crate::kept::{self, Kept};

/// How long a whole version may take -- the fetcher's policy's deadline:
/// abuse.ch's largest arrives in seconds.
pub const WHOLE: Duration = atomos_http_agent::policy::FEEDS.deadline();

/// How long a publisher that asks to be left alone, and does not say until
/// when, is left alone: an hour, in seconds.
pub const PATIENCE: u64 = 3600;

/// The longest a publisher's `Retry-After` is followed: a day, in seconds --
/// a longer one is read as a day, after which it is asked again.
pub const LONGEST_WAIT: u64 = 24 * 3600;

/// What a publisher answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// A version, with what to ask whether it changed with next time.
    Version {
        /// Its text.
        text: String,
        /// Its entity tag, where the publisher gave a printable one.
        tag: Option<String>,
        /// Its date, where the publisher gave a printable one.
        modified: Option<String>,
    },
    /// The version kept, which the publisher says is its own still.
    Unchanged(Kept),
    /// Nothing at the address (404): DB-IP's database of a month not
    /// published yet.
    Absent,
    /// The publisher asks to be left alone until this moment, in seconds
    /// since 1970.
    Waiting(u64),
}

atomos_error::error! {
    /// Why a version could not be fetched.
    #[error("fetching {address}: {why}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Error {
        /// The address, its key replaced by `<key>`.
        pub address: String,
        /// What the client said, the key taken out of it.
        pub why: String,
        /// Whether the publisher's server answered at all: not where its name
        /// did not resolve, it could not be connected to or did not answer in
        /// time -- the state of the way to it, which a retry may outlast
        /// ([`crate::program::RETRY`]). A retry costs the publisher nothing
        /// where nothing reached it.
        pub reached: bool,
    }
}

atomos_error::error! {
    /// Why what was sent packed is no text: DB-IP's database, unpacked.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Unpacking {
        /// It is no gzip stream, or a broken one.
        #[error("what was sent is no file packed with gzip")]
        NoGzip,
        /// It unpacks to more than [`UNPACKED`].
        #[error("what was sent unpacks to more than 128 MiB")]
        TooLarge,
        /// It unpacks to bytes that are not UTF-8.
        #[error("what was sent unpacks to no text")]
        NoText,
    }
}

/// What `feed`'s publisher answers at `url` -- its address with `key` in
/// it -- asked by `client`, which reaches its host, whether the version
/// `before` changed, at `now`: [`answered`], the feed's address said and
/// DB-IP's database unpacked.
///
/// # Errors
///
/// Those of [`answered`].
pub fn fetched(
    client: &atomos_https::Client,
    feed: Feed,
    url: &str,
    key: &str,
    before: Option<&Kept>,
    now: u64,
) -> Result<Answer, Error> {
    answered(
        client,
        &Asked {
            url,
            address: feed.address(),
            key,
            packed: feed.format() == Format::Countries,
        },
        before,
        now,
    )
}

/// What one fetch asks: the address, how it is said, the secret in it, and
/// whether what is sent is packed. The one shape both the threat feeds and
/// a program's lists ([`crate::data`]) are asked in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked<'a> {
    /// The address asked, a secret in it where there is one.
    pub url: &'a str,
    /// The address as a line may say it, the secret replaced.
    pub address: String,
    /// The secret in the address, taken out of whatever the client says:
    /// empty where there is none.
    pub key: &'a str,
    /// Whether what is sent is packed with gzip, and unpacked to no more
    /// than [`UNPACKED`].
    pub packed: bool,
}

/// What the server at `asked`'s address answers asked by `client`, which
/// reaches its host, whether the version `before` changed, at `now` (RFC
/// 9110, 13.1): [`got`], its bytes read as text -- unpacked first where
/// `asked` is packed.
///
/// # Errors
///
/// [`Error`] where the server cannot be asked, answers anything but a
/// version, 304, 404, 429 or 503, sends more than [`HEAVIEST`] bytes or no
/// text -- or, packed, unpacks to more than [`UNPACKED`] or to no text.
pub fn answered(
    client: &atomos_https::Client,
    asked: &Asked<'_>,
    before: Option<&Kept>,
    now: u64,
) -> Result<Answer, Error> {
    let refused = |why: String| asked.refused(why);
    Ok(match got(client, asked, before, (now, HEAVIEST))? {
        Got::Bytes {
            bytes,
            tag,
            modified,
        } => Answer::Version {
            text: if asked.packed {
                unpacked(&bytes).map_err(|why| refused(why.to_string()))?
            } else {
                String::from_utf8(bytes)
                    .map_err(|_| refused("the server sent no UTF-8 text".to_owned()))?
            },
            tag,
            modified,
        },
        Got::Unchanged(known) => Answer::Unchanged(known),
        Got::Absent => Answer::Absent,
        Got::Waiting(until) => Answer::Waiting(until),
    })
}

impl Asked<'_> {
    /// The fetch refused for `why`, the secret taken out of it: a server
    /// that answered.
    fn refused(&self, why: String) -> Error {
        Error {
            address: self.address.clone(),
            why: if self.key.is_empty() {
                why
            } else {
                why.replace(self.key, "<key>")
            },
            reached: true,
        }
    }
}

/// What a server answered, its bytes as they came.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Got {
    /// A version, with what to ask whether it changed with next time.
    Bytes {
        /// Its bytes.
        bytes: Vec<u8>,
        /// Its entity tag, where the server gave a printable one.
        tag: Option<String>,
        /// Its date, where the server gave a printable one.
        modified: Option<String>,
    },
    /// The version kept, which the server says is its own still.
    Unchanged(Kept),
    /// Nothing at the address (404).
    Absent,
    /// The server asks to be left alone until this moment, in seconds
    /// since 1970.
    Waiting(u64),
}

/// What the server at `asked`'s address answers asked by `client`, which
/// reaches its host, whether the version `before` changed, at `now`, of
/// `most` bytes at the most (RFC 9110, 13.1): the one conditional fetch
/// every file atomos-feeds takes is asked by -- a feed, a program's list,
/// a signed changeset and the files it names -- and the one place a
/// server's wish to be left alone is heard.
///
/// # Errors
///
/// [`Error`] where the server cannot be asked, answers anything but a
/// version, 304, 404, 429 or 503, or sends more than `most` bytes.
pub fn got(
    client: &atomos_https::Client,
    asked: &Asked<'_>,
    before: Option<&Kept>,
    (now, most): (u64, u64),
) -> Result<Got, Error> {
    let refused = |why: String| asked.refused(why);
    // An error before any answer is the way's, never the publisher's.
    let unreached = |error: atomos_http_agent::Failure| Error {
        reached: false,
        ..refused(atomos_error::said(&error))
    };
    let mut request = client.get(asked.url);
    // A version withdrawn holds nothing to compare with: it is fetched whole.
    if let Some(before) = before.filter(|before| before.entries > 0) {
        if let Some(tag) = &before.tag {
            request = request.header("If-None-Match", tag);
        } else if let Some(modified) = &before.modified {
            request = request.header("If-Modified-Since", modified);
        }
    }
    let answer = request
        .call(atomos_http_agent::Bound::new(most, WHOLE))
        .map_err(unreached)?;
    let said = |header: &str| answer.header(header).map(str::to_owned);
    match answer.status() {
        200 => {
            let (tag, modified) = (
                kept::validator(said("etag").as_deref()),
                kept::validator(said("last-modified").as_deref()),
            );
            let bytes = answer
                .read()
                .map_err(|why| refused(atomos_error::said(&why)))?;
            Ok(Got::Bytes {
                bytes,
                tag,
                modified,
            })
        }
        304 => match before.filter(|before| before.entries > 0) {
            Some(before) => Ok(Got::Unchanged(before.clone())),
            None => Err(refused(
                "the server answered 304, unchanged, and nothing was kept to compare with"
                    .to_owned(),
            )),
        },
        404 => Ok(Got::Absent),
        429 | 503 => Ok(Got::Waiting(until(said("retry-after"), now))),
        status => Err(refused(format!("the server answered {status}"))),
    }
}

/// Until when a publisher that answered 429 or 503 at `now`, saying
/// `retry_after`, is left alone: what it said, an hour where it said
/// nothing it can be read by, a day at the most.
fn until(retry_after: Option<String>, now: u64) -> u64 {
    now + retry_after
        .and_then(|after| atomos_http::retry_after(&after, now))
        .unwrap_or(PATIENCE)
        .min(LONGEST_WAIT)
}

/// What a collection's server answered asked for a page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Paged {
    /// The page, its text whole, and when the last object of it was added
    /// to the collection, where the server said it in
    /// `X-TAXII-Date-Added-Last` as a STIX timestamp (TAXII 2.1, section
    /// 3.7).
    Page {
        /// Its text.
        text: String,
        /// When its last object was added.
        added_last: Option<String>,
    },
    /// Nothing at the collection's address (404).
    Absent,
    /// The server asks to be left alone until this moment, in seconds since
    /// 1970.
    Waiting(u64),
}

/// The longest moment `X-TAXII-Date-Added-Last` may say: a STIX timestamp
/// to the nanosecond is 30 characters.
const LONGEST_MOMENT: usize = 64;

/// What the server of `collection` answers asked by `client`, which reaches
/// its host, for the page of its indicators `continued` -- the first where
/// it is none -- with `authorization`, the request's `Authorization`
/// ([`collection::authorization`]), at `now`, within `within`.
///
/// # Errors
///
/// [`Error`] where the server cannot be asked, refuses the credentials
/// (401, 403), answers anything but a page, 404, 429 or 503, does not
/// answer within `within`, or sends more than
/// [`collection::HEAVIEST_PAGE`] bytes or no text.
pub fn page(
    client: &atomos_https::Client,
    (collection, authorization): (&Collection, &str),
    continued: Option<&collection::Continued>,
    now: u64,
    within: Duration,
) -> Result<Paged, Error> {
    let refused = |why: String| Error {
        address: collection.url().to_owned(),
        why,
        reached: true,
    };
    let answer = client
        .get(&collection.objects(continued))
        .header("Accept", collection::MEDIA_TYPE)
        .header("Authorization", authorization)
        .within(within)
        .call(atomos_http_agent::Bound::new(
            collection::HEAVIEST_PAGE,
            within,
        ))
        .map_err(|error| Error {
            reached: false,
            ..refused(atomos_error::said(&error))
        })?;
    match answer.status() {
        200 => {
            let added_last = answer
                .header("x-taxii-date-added-last")
                .filter(|moment| {
                    moment.len() <= LONGEST_MOMENT && crate::stix::timestamp(moment).is_some()
                })
                .map(str::to_owned);
            let text = answer
                .read()
                .map_err(|error| refused(atomos_error::said(&error)))
                .and_then(|body| {
                    String::from_utf8(body)
                        .map_err(|_| refused("the server sent no UTF-8 text".to_owned()))
                })?;
            Ok(Paged::Page { text, added_last })
        }
        404 => Ok(Paged::Absent),
        status @ (401 | 403) => Err(refused(format!(
            "the server refused the collection's credentials ({status})"
        ))),
        429 | 503 => Ok(Paged::Waiting(until(
            answer.header("retry-after").map(str::to_owned),
            now,
        ))),
        status => Err(refused(format!("the server answered {status}"))),
    }
}

/// `packed`, a file packed with gzip, unpacked as text.
///
/// # Errors
///
/// [`Unpacking`]: no gzip, past [`UNPACKED`], or not UTF-8.
pub fn unpacked(packed: &[u8]) -> Result<String, Unpacking> {
    let bounds = Bounds {
        expanded_bytes: UNPACKED,
        memory_bytes: PRESET_MEMORY,
    };
    let bytes = decode(Gzip::default(), packed, bounds).map_err(|error| match error {
        atomos_archive_decoder::Error::Expanded { .. } => Unpacking::TooLarge,
        _ => Unpacking::NoGzip,
    })?;
    String::from_utf8(bytes).map_err(|_| Unpacking::NoText)
}

#[cfg(test)]
mod tests {
    use atomos_archive_encoder::{Encoder, Encoding};
    use atomos_archive_methods::Gzip;
    use atomos_cryptography::tls::revocation::{Checked, Unchecked};
    use atomos_testkit::published::{Document, Published};
    use atomos_testkit::timeout::Timeout;

    use super::{Answer, Error, LONGEST_WAIT, PATIENCE, Paged, Unpacking, fetched, page, unpacked};
    use crate::collection::{self, HEAVIEST_PAGE};
    use crate::feed::{Feed, HEAVIEST};
    use crate::kept::Kept;

    /// The fetcher's client, trusting `published` alone, judging nothing
    /// by revocation: the publisher is the test's own.
    fn client(published: &Published) -> atomos_https::Client {
        atomos_https::Client::trusting_only(
            atomos_http_agent::policy::FEEDS,
            published.pem(),
            atomos_cryptography::tls::revocation::Authority::Project,
            Checked::Not(Unchecked::TestAuthority),
        )
        .expect("a client")
    }

    fn kept(entries: usize, tag: Option<&str>, modified: Option<&str>) -> Kept {
        Kept {
            fetched: 0,
            since: 0,
            entries,
            tag: tag.map(str::to_owned),
            modified: modified.map(str::to_owned),
            until: None,
            ends: Vec::new(),
        }
    }

    #[test]
    fn a_version_is_fetched_with_what_to_ask_with_next_time() {
        let published = Published::start();
        published.publish(
            "/list.txt",
            Document {
                body: b"45.33.32.156\n".to_vec(),
                entity_tag: Some("\"1\"".to_owned()),
                modified: Some("Tue, 30 Jun 2026 04:53:05 GMT".to_owned()),
                ..Document::default()
            },
        );
        let url = published.url("/list.txt");
        assert_eq!(
            fetched(&client(&published), Feed::Feodo, &url, "", None, 0),
            Ok(Answer::Version {
                text: "45.33.32.156\n".to_owned(),
                tag: Some("\"1\"".to_owned()),
                modified: Some("Tue, 30 Jun 2026 04:53:05 GMT".to_owned()),
            })
        );
        // Asked with its tag, it is unchanged; with its date alone too.
        let before = kept(1, Some("\"1\""), None);
        assert_eq!(
            fetched(&client(&published), Feed::Feodo, &url, "", Some(&before), 0),
            Ok(Answer::Unchanged(before.clone()))
        );
        let before = kept(1, None, Some("Tue, 30 Jun 2026 04:53:05 GMT"));
        assert_eq!(
            fetched(&client(&published), Feed::Feodo, &url, "", Some(&before), 0),
            Ok(Answer::Unchanged(before.clone()))
        );
        // A version withdrawn asks for the whole version.
        let before = kept(0, Some("\"1\""), None);
        assert!(matches!(
            fetched(&client(&published), Feed::Feodo, &url, "", Some(&before), 0),
            Ok(Answer::Version { .. })
        ));
        let heard = published.heard();
        assert_eq!(
            heard
                .iter()
                .map(|heard| heard.conditional)
                .collect::<Vec<_>>(),
            [false, true, true, false]
        );
    }

    /// `text` packed with gzip.
    fn packed(text: &[u8]) -> Vec<u8> {
        use std::io::Write as _;
        let mut packing = Encoder::new(Encoding::Gzip(Gzip(6)), Vec::new()).expect("an encoder");
        packing.write_all(text).expect("packed");
        packing.finish().expect("packed")
    }

    #[test]
    fn db_ip_s_packed_database_is_unpacked_as_text() {
        let published = Published::start();
        let csv = b"1.0.0.0,1.0.0.255,AU\n";
        published.publish(
            "/dbip.csv.gz",
            Document {
                body: packed(csv),
                ..Document::default()
            },
        );
        published.publish(
            "/plain.csv.gz",
            Document {
                body: csv.to_vec(),
                ..Document::default()
            },
        );
        let asked = |path: &str| {
            fetched(
                &client(&published),
                Feed::Countries,
                &published.url(path),
                "",
                None,
                0,
            )
        };
        assert_eq!(
            asked("/dbip.csv.gz"),
            Ok(Answer::Version {
                text: "1.0.0.0,1.0.0.255,AU\n".to_owned(),
                tag: None,
                modified: None,
            })
        );
        let error = asked("/plain.csv.gz").expect_err("refused");
        assert_eq!(error.why, "what was sent is no file packed with gzip");
        assert_eq!(
            error.address,
            "https://download.db-ip.com/free/dbip-country-lite-<month>.csv.gz"
        );
    }

    #[test]
    fn a_packed_file_unpacks_to_text_within_its_bound_or_not_at_all() {
        assert_eq!(unpacked(&packed(b"a\n")), Ok("a\n".to_owned()));
        assert_eq!(unpacked(&packed(&[0xff, 0xfe])), Err(Unpacking::NoText));
        assert_eq!(unpacked(b"plain"), Err(Unpacking::NoGzip));
        // A bomb: 129 MiB of naughts, packed to a few hundred kilobytes.
        let bomb = packed(&vec![0; 129 * 1024 * 1024]);
        assert!(bomb.len() < 1024 * 1024, "{}", bomb.len());
        assert_eq!(unpacked(&bomb), Err(Unpacking::TooLarge));
        // Each said as the fetcher's log says it.
        assert_eq!(
            Unpacking::TooLarge.to_string(),
            "what was sent unpacks to more than 128 MiB"
        );
        assert_eq!(
            Unpacking::NoText.to_string(),
            "what was sent unpacks to no text"
        );
    }

    #[test]
    fn a_publisher_that_asks_to_be_left_alone_is() {
        let published = Published::start();
        let answered = |status, retry: Option<&str>| {
            published.publish(
                "/list.txt",
                Document {
                    status: Some(status),
                    retry_after: retry.map(str::to_owned),
                    ..Document::default()
                },
            );
            fetched(
                &client(&published),
                Feed::Feodo,
                &published.url("/list.txt"),
                "",
                None,
                1_000,
            )
        };
        assert_eq!(answered(429, Some("120")), Ok(Answer::Waiting(1_120)));
        assert_eq!(answered(503, None), Ok(Answer::Waiting(1_000 + PATIENCE)));
        assert_eq!(
            answered(429, Some("9999999")),
            Ok(Answer::Waiting(1_000 + LONGEST_WAIT))
        );
        assert_eq!(answered(429, Some("soon")), Ok(Answer::Waiting(4_600)));
        assert_eq!(answered(404, None), Ok(Answer::Absent));
        let error = answered(410, None).expect_err("refused");
        assert_eq!(error.why, "the server answered 410");
        // An answer, however unwelcome, is the publisher's: it was reached.
        assert!(error.reached);
        // A 304 nobody asked for is no answer.
        assert!(
            answered(304, None)
                .expect_err("refused")
                .why
                .contains("nothing was kept")
        );
    }

    #[test]
    fn a_failure_is_said_with_the_address_and_never_the_key() {
        let published = Published::start();
        published.publish(
            "/v2/files/exports/sesame/rpz.txt",
            Document {
                status: Some(401),
                ..Document::default()
            },
        );
        let error = fetched(
            &client(&published),
            Feed::Urlhaus,
            &published.url("/v2/files/exports/sesame/rpz.txt"),
            "sesame",
            None,
            0,
        )
        .expect_err("refused");
        assert_eq!(
            error.address,
            "https://urlhaus-api.abuse.ch/v2/files/exports/<key>/rpz.txt"
        );
        assert_eq!(error.why, "the server answered 401");
        // A plain address is refused before anything is sent: the fetcher
        // asks over HTTPS alone.
        let error = fetched(
            &client(&published),
            Feed::Urlhaus,
            "http://sesame.invalid/",
            "sesame",
            None,
            0,
        )
        .expect_err("refused");
        assert!(
            !atomos_error::said(&error).contains("sesame"),
            "{}",
            atomos_error::said(&error)
        );
        assert!(
            atomos_error::said(&error).contains("over HTTPS alone"),
            "{}",
            atomos_error::said(&error)
        );
        // Refused before anything was sent: nothing reached a publisher.
        assert!(!error.reached);
        assert_eq!(
            Error {
                address: "a".to_owned(),
                why: "b".to_owned(),
                reached: true,
            }
            .to_string(),
            "fetching a: b"
        );
    }

    /// Boundary, in the one shape of a fetcher's body bound
    /// (`atomos_testkit::bound`): a version as heavy as a version may weigh
    /// ([`HEAVIEST`]) is read whole, and one a byte heavier is refused for
    /// its weight, as the publisher's. Oracle: the bound the module states.
    #[test]
    fn a_version_is_read_to_its_weight_and_one_a_byte_heavier_refused() {
        let published = Published::start();
        let client = client(&published);
        let read = atomos_testkit::bound::holds(
            HEAVIEST,
            |weight| {
                published.publish(
                    "/list.txt",
                    Document {
                        body: vec![b'#'; usize::try_from(weight).expect("a weight in memory")],
                        ..Document::default()
                    },
                );
                fetched(
                    &client,
                    Feed::Feodo,
                    &published.url("/list.txt"),
                    "",
                    None,
                    0,
                )
            },
            |refused| refused.reached && refused.why.contains("longer than"),
        );
        assert!(
            matches!(&read, Answer::Version { text, .. } if u64::try_from(text.len()) == Ok(HEAVIEST)),
            "a version of {HEAVIEST} bytes"
        );
    }

    /// Boundary, in the one shape of a fetcher's body bound
    /// (`atomos_testkit::bound`): a page of the collection as heavy as a
    /// page may weigh ([`HEAVIEST_PAGE`]) is read whole, and one a byte
    /// heavier is refused for its weight, as the server's. Oracle: the
    /// bound the collection's module states.
    #[test]
    fn a_collection_s_page_is_read_to_its_weight_and_one_a_byte_heavier_refused() {
        let published = Published::start();
        let client = client(&published);
        let collection = collection::read(
            &published.url("/taxii2/api1/collections/91a7b528-80eb-42ed-a74d-c6fbd5a26116/"),
        )
        .expect("a collection");
        let objects = collection.objects(None);
        let path = objects
            .strip_prefix(&published.url(""))
            .expect("the publisher's address");
        let read = atomos_testkit::bound::holds(
            HEAVIEST_PAGE,
            |weight| {
                published.publish(
                    path,
                    Document {
                        body: vec![b' '; usize::try_from(weight).expect("a weight in memory")],
                        ..Document::default()
                    },
                );
                page(
                    &client,
                    (&collection, "Basic YXRvbW9zOm9wZW4gc2VzYW1l"),
                    None,
                    0,
                    Timeout::Answer.duration(),
                )
            },
            |refused| refused.reached && refused.why.contains("longer than"),
        );
        assert!(
            matches!(&read, Paged::Page { text, .. } if u64::try_from(text.len()) == Ok(HEAVIEST_PAGE)),
            "a page of {HEAVIEST_PAGE} bytes"
        );
    }

    #[test]
    fn a_version_that_is_no_text_is_refused() {
        let published = Published::start();
        published.publish(
            "/list.txt",
            Document {
                body: vec![0xff, 0xfe, 0x00],
                ..Document::default()
            },
        );
        // Its body is the publisher's answer all the same.
        assert!(
            fetched(
                &client(&published),
                Feed::Feodo,
                &published.url("/list.txt"),
                "",
                None,
                0
            )
            .expect_err("refused")
            .reached
        );
    }

    #[test]
    fn a_version_cut_short_is_refused_as_the_publisher_s() {
        let published = Published::start();
        published.publish(
            "/list.txt",
            Document {
                body: b"203.0.113.1\n203.0.113.2\n".to_vec(),
                cut: true,
                ..Document::default()
            },
        );
        let error = fetched(
            &client(&published),
            Feed::Feodo,
            &published.url("/list.txt"),
            "",
            None,
            0,
        )
        .expect_err("refused");
        // The answer came, and ended before the length it said: the read's
        // own word for it, under the version's address.
        assert!(error.reached, "{}", atomos_error::said(&error));
        assert!(
            atomos_error::said(&error).contains("cut short"),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn a_publisher_that_cannot_be_connected_to_was_not_reached() {
        // A port held and never listening: the connection is refused at
        // once.
        let (_held, closed) = atomos_testkit::listening::refusing();
        let url = format!("https://{closed}/list.txt");
        let error = fetched(&client(&Published::start()), Feed::Feodo, &url, "", None, 0)
            .expect_err("not reached");
        assert!(!error.reached, "{}", atomos_error::said(&error));
        assert!(
            error
                .to_string()
                .starts_with("fetching https://feodotracker")
        );
    }
}
