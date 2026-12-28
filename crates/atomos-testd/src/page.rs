// SPDX-License-Identifier: Apache-2.0

//! A page a claim asks for, by its URL (Q-186): whether it is asked over
//! TLS, the host the request names, and the port it is asked at -- what the
//! prober connects to and the breaker closes.
//!
//! And a page the world serves in its server's stead (M1.7): a page the
//! project's tests ask a machine for over HTTPS is out in the world, which
//! the prober stands for, so it answers it as the test asks it to be
//! answered -- over the TLS this daemon holds itself
//! ([`crate::provider::Https`]), with the certificate the world's clock is
//! served with. What is then asked is the machine's way to it: its
//! resolver, its route out and its client's TLS.

use std::io::{Read, Write};
use std::path::Path;

use atomos_device_simulator::{Arrived, Came, Connection};
use atomos_http::server as machine;
use atomos_http::{Fields, Framing, Limits, MessageLimits, Request, Response, Scheme, StatusLine};
use atomos_uri::{Authority, Host, Reference};

use crate::provider::Https;

/// The file of the world's pages, in the directory the prober writes them
/// and the world's certificate into: a `page` line each.
pub(crate) const PAGES: &str = "pages";

/// What of a request is read: 8 KiB of its head at the most, and no body
/// longer than a page's.
const LIMITS: MessageLimits = MessageLimits {
    head: Limits {
        head: 8192,
        ..Limits::STANDARD
    },
    length: 64 << 10,
    extension: 1024,
    trailers: 1024,
    interim: 0,
};

/// A request's connection, once its TLS is held: the first failure to
/// read kept, to be said.
struct Kept<S> {
    stream: S,
    failed: Option<std::io::Error>,
}

impl<S: Read> Read for Kept<S> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.stream.read(buffer).inspect_err(|error| {
            self.failed.get_or_insert_with(|| {
                std::io::Error::new(error.kind(), atomos_error::said(error))
            });
        })
    }
}

impl<S: Write> Write for Kept<S> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.stream.write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

/// One request, read from `stream` once its TLS is held, by atomos-http's
/// server machine, and answered on it with what
/// `answer` makes of it -- a status and a body of plain text -- and the
/// connection closed: a request the machine refuses (HTTP/1.0, no host, a
/// head that does not read) answered as it refuses it, one cut off
/// answered nothing.
///
/// # Errors
///
/// Where the request could not be read, `answer` failed, or the answer
/// could not be written.
pub(crate) fn answered_once(
    stream: impl Read + Write,
    answer: impl FnOnce(&Request) -> Result<(u16, String), std::io::Error>,
) -> Result<(), std::io::Error> {
    let mut connection = Connection::new(Kept {
        stream,
        failed: None,
    });
    let Arrived {
        request,
        answer: to_answer,
        ..
    } = match connection.request(machine::Receiving::new(LIMITS, Scheme::Https)) {
        Came::Arrived(arrived) => *arrived,
        Came::Refused(refused) => {
            let kept = connection.stream();
            kept.write_all(&refused.answer())?;
            return kept.flush();
        }
        Came::Ended => return connection.stream().failed.take().map_or(Ok(()), Err),
    };
    let (status, body) = answer(request.head())?;
    let unwritable = |_| std::io::Error::other("the answer is none the server's machine writes");
    let response = Response::new(StatusLine::new(status).map_err(unwritable)?)
        .with("Content-Type", "text/plain")
        .map_err(unwritable)?;
    let mut out = Vec::new();
    let framing = Framing::Length(body.len() as u64);
    if let machine::Responded::Sending(mut sending) = to_answer
        .closing()
        .respond(&response, framing, &mut out)
        .map_err(unwritable)?
    {
        sending
            .write(body.as_bytes(), &mut out)
            .map_err(std::io::Error::other)?;
        sending
            .finish(&Fields::default(), &mut out)
            .map_err(std::io::Error::other)?;
    }
    let kept = connection.stream();
    kept.write_all(&out)?;
    kept.flush()
}

/// A page's URL, read for where it is asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Page {
    /// Whether it is `https://`.
    pub(crate) https: bool,
    /// The host the request names: the name the machine is asked for, in
    /// lower case, or an IPv4 address.
    pub(crate) host: String,
    /// The port: the URL's, or its scheme's.
    pub(crate) port: u16,
}

impl Page {
    /// The page `url` names, where it names one, read by atomos-uri's one
    /// reader of URI references: `http://` or `https://`, a host of
    /// letters, digits, dots and hyphens or an IPv4 address, no user, and
    /// a port where it is not the scheme's, never 0.
    pub(crate) fn of(url: &str) -> Option<Self> {
        let reference = Reference::read(url).ok()?;
        let https = reference.scheme() == Some("https");
        let authority = reference.authority().filter(|authority| {
            (https || reference.scheme() == Some("http")) && authority.userinfo().is_none()
        })?;
        let host = match authority.host()? {
            Host::Name(name) if !name.as_str().contains('_') => name.to_string(),
            Host::V4(address) => address.to_string(),
            _ => return None,
        };
        let port = authority.port().unwrap_or(if https { 443 } else { 80 });
        (port > 0).then_some(Self { https, host, port })
    }
}

/// A page the world serves, as `atomos test` writes it in the world, a
/// `page` line: its host and port, the path asked, the status it is
/// answered with, and what its body holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Stood {
    /// Its host, by name or address.
    pub(crate) host: String,
    /// Its port.
    pub(crate) port: u16,
    /// The path and the query asked, as the request line has them.
    pub(crate) path: String,
    /// The status it is answered with.
    pub(crate) status: u16,
    /// What its body holds: the text the test names, or nothing.
    pub(crate) contains: String,
}

impl Stood {
    /// The page a `page` line's fields after the kind name, unescaped.
    pub(crate) fn read(fields: &[String]) -> Option<Self> {
        let [host, port, path, status, contains] = fields else {
            return None;
        };
        Some(Self {
            host: host.clone(),
            port: port.parse().ok()?,
            path: path.clone(),
            status: status.parse().ok()?,
            contains: contains.clone(),
        })
    }

    /// Its `page` line again, each field in the one escape of a table's
    /// column, as the world writes it (`atomos_tsv::escape`).
    pub(crate) fn line(&self) -> String {
        format!(
            "page\t{}\t{}\t{}\t{}\t{}\n",
            atomos_tsv::escape(&self.host),
            self.port,
            atomos_tsv::escape(&self.path),
            self.status,
            atomos_tsv::escape(&self.contains)
        )
    }
}

/// The pages `text` holds, a `page` line each, as [`Stood::line`] writes
/// them.
///
/// # Errors
///
/// The first line that is not a page's.
pub(crate) fn stood(text: &str) -> Result<Vec<Stood>, String> {
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let fields = crate::claim::fields(line)?;
            match fields.split_first() {
                Some((kind, rest)) if kind == "page" => Stood::read(rest),
                _ => None,
            }
            .ok_or_else(|| format!("{line:?} is no page"))
        })
        .collect()
}

/// One request, read from `stream` once the TLS is held, answered on it
/// ([`answered_once`]): the page among `pages` its request line and its
/// `Host` name, with the status and the body it is to be answered with --
/// and 404 for anything else.
///
/// # Errors
///
/// Where the request could not be read or the answer written.
pub(crate) fn answer(pages: &[Stood], stream: impl Read + Write) -> Result<(), std::io::Error> {
    answered_once(stream, |request| {
        let asked = if request.method() == "GET" {
            request.target()
        } else {
            ""
        };
        // The `Host` field's host, without its port: an IPv6 address in
        // its brackets, as a page's line names it.
        let host = request
            .fields()
            .text("host")
            .and_then(|host| Authority::read(host).ok())
            .and_then(|authority| authority.host().map(ToString::to_string))
            .unwrap_or_default();
        let found = pages
            .iter()
            .find(|page| page.host.eq_ignore_ascii_case(&host) && page.path == asked);
        Ok(found.map_or((404, "nothing here".to_owned()), |page| {
            (page.status, page.contains.clone())
        }))
    })
}

/// `serve-page <address:port> <directory>`: the world's pages the file
/// [`PAGES`] in the directory holds, served over HTTPS at the address and
/// port under the world's certificate and its key the prober wrote beside
/// it, each request as [`answer`] answers it.
///
/// # Errors
///
/// Other arguments, a file of pages that does not read, or a server that
/// could not be bound ([`Https::bound`]).
pub(crate) fn serving(arguments: &[String]) -> Result<Https, String> {
    let [at, directory] = arguments else {
        return Err(
            "its arguments are the address and port, and the directory of the world's pages"
                .to_owned(),
        );
    };
    let directory = Path::new(directory);
    let written = directory.join(PAGES);
    let pages = std::fs::read_to_string(&written)
        .map_err(|error| format!("{}: {}", written.display(), atomos_error::said(&error)))
        .and_then(|text| stood(&text))?;
    Https::bound(at, directory, move |stream, _| answer(&pages, stream))
}

#[cfg(test)]
mod tests {
    use super::{PAGES, Page, Stood, answer, serving, stood};
    use crate::provider::tests::{Broken, Exchange, asked_over_tls, certified};

    /// A page the world serves on 8443, its body with a tab and a backslash
    /// in it.
    fn status() -> Stood {
        Stood {
            host: "status.example.net".to_owned(),
            port: 8443,
            path: "/health?full=1".to_owned(),
            status: 200,
            contains: "all\twell\\".to_owned(),
        }
    }

    /// What the world answers `request` with, serving [`status`].
    fn answered(request: &str) -> String {
        let mut exchange = Exchange::of(request.as_bytes());
        answer(&[status()], &mut exchange).expect("answered");
        String::from_utf8(exchange.answered).expect("text")
    }

    #[test]
    fn the_world_serves_its_pages_as_a_server_of_the_outside_speaks_tls() {
        // Requirement: the world's pages are served over the TLS every
        // server of atomos's speaks to the outside, which a machine's
        // strict client reaches without an exception (D-20261227-1555-8),
        // from the file of pages the prober wrote. Technique: one request
        // of the served page; oracle: its answer.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-pages-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        std::fs::write(at.join(PAGES), status().line()).expect("written");
        let authority = certified(at, "status.example.net");
        let server = serving(&["127.0.0.1:0".to_owned(), at.display().to_string()]).expect("bound");
        let answer = asked_over_tls(
            server,
            ("status.example.net", &authority),
            "GET /health?full=1 HTTP/1.1\r\nHost: status.example.net\r\n\r\n",
        );
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
        assert!(answer.ends_with("\r\n\r\nall\twell\\"), "{answer}");
    }

    #[test]
    fn the_world_s_pages_are_bound_as_their_arguments_and_their_file_say() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-pages-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let directory = at.display().to_string();
        let pages = at.join(PAGES);
        let why = |arguments: &[String]| serving(arguments).err().unwrap_or_default();
        for wrong in [
            Vec::new(),
            vec![directory.clone()],
            vec![
                "127.0.0.1:0".to_owned(),
                directory.clone(),
                "more".to_owned(),
            ],
        ] {
            assert_eq!(
                why(&wrong),
                "its arguments are the address and port, and the directory of the world's pages",
                "{wrong:?}"
            );
        }
        let told = ["127.0.0.1:0".to_owned(), directory];
        assert!(
            why(&told).starts_with(&format!("{}: ", pages.display())),
            "no file"
        );
        std::fs::write(&pages, "name\tstatus.example.net\t-\n").expect("written");
        assert!(why(&told).ends_with("is no page"), "{}", why(&told));
        // The pages, and no certificate the prober wrote beside them.
        std::fs::write(&pages, status().line()).expect("written");
        assert!(
            why(&told).starts_with(&format!(
                "{}: ",
                at.join(crate::probe::CERTIFICATE).display()
            )),
            "{}",
            why(&told)
        );
    }

    #[test]
    fn a_page_the_world_serves_is_read_as_its_line_writes_it() {
        let line = status().line();
        assert_eq!(
            line,
            "page\tstatus.example.net\t8443\t/health?full=1\t200\tall\\twell\\\\\n"
        );
        assert_eq!(
            stood(&format!("{line}\n{line}")),
            Ok(vec![status(), status()])
        );
        // A carriage return at a field's end, which a line's reading would
        // take off with the line's end, written `\r` and read back.
        let returned = Stood {
            contains: "all well\r".to_owned(),
            ..status()
        };
        assert!(returned.line().ends_with("\tall well\\r\n"));
        assert_eq!(stood(&returned.line()), Ok(vec![returned]));
        for not_one in [
            "name\tstatus.example.net\t-",
            "page\tstatus.example.net\t8443\t/\t200",
            "page\tstatus.example.net\thttps\t/\t200\t",
            "page\tstatus.example.net\t8443\t/\tOK\t",
        ] {
            assert!(stood(not_one).is_err(), "{not_one}");
        }
    }

    /// What the world answers a request for [`status`]'s page with, the
    /// page answered with `status` and holding `contains`.
    fn answered_as(status: u16, contains: &str) -> Result<String, std::io::Error> {
        let page = Stood {
            status,
            contains: contains.to_owned(),
            ..self::status()
        };
        let mut exchange =
            Exchange::of(b"GET /health?full=1 HTTP/1.1\r\nHost: status.example.net\r\n\r\n");
        answer(&[page], &mut exchange)
            .map(|()| String::from_utf8_lossy(&exchange.answered).into_owned())
    }

    // Requirement: a page with nothing in it is answered whole, its length
    // nought; one whose status or content no answer can carry -- a status
    // no status line holds, an interim one, content to a `204` -- is said
    // and never answered. Technique: boundary and partition of the statuses
    // a page's line may hold. Oracle: RFC 9110 sections 15 and 15.3.5.
    #[test]
    fn an_empty_page_is_answered_and_one_no_answer_carries_is_refused() {
        assert_eq!(
            answered_as(200, "").expect("answered"),
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 0\r\n\
             Connection: close\r\n\r\n"
        );
        for (status, contains) in [(1000, "x"), (99, "x"), (101, ""), (204, "x")] {
            let refused = answered_as(status, contains).expect_err("no answer carries it");
            assert_eq!(
                refused.to_string(),
                "the answer is none the server's machine writes",
                "{status}"
            );
        }
    }

    #[test]
    fn the_world_answers_its_page_by_the_host_and_the_path_and_nothing_else() {
        // Asked as the machine's claim asks it: by its name, its port in
        // the Host as a browser writes it, in any case.
        let page = answered(
            "GET /health?full=1 HTTP/1.1\r\nHost: Status.Example.NET:8443\r\n\
             Connection: close\r\n\r\n",
        );
        assert_eq!(
            page,
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 9\r\n\
             Connection: close\r\n\r\nall\twell\\"
        );
        for elsewhere in [
            "GET /health HTTP/1.1\r\nHost: status.example.net\r\n\r\n",
            "GET /health?full=1 HTTP/1.1\r\nHost: wiki.example.org\r\n\r\n",
            "POST /health?full=1 HTTP/1.1\r\nHost: status.example.net\r\n\r\n",
        ] {
            assert!(
                answered(elsewhere).starts_with("HTTP/1.1 404 Not Found\r\n")
                    && answered(elsewhere).ends_with("\r\n\r\nnothing here"),
                "{elsewhere}"
            );
        }
        // A request of HTTP/1.0, and one that names no host, refused as
        // the server's machine refuses them; one cut off asks for nothing
        // and is answered nothing.
        for (refused, status) in [
            (
                "GET /health?full=1 HTTP/1.0\r\nHost: status.example.net\r\n\r\n",
                "505",
            ),
            ("GET /health?full=1 HTTP/1.1\r\n\r\n", "400"),
        ] {
            assert!(
                answered(refused).starts_with(&format!("HTTP/1.1 {status} ")),
                "{refused}"
            );
        }
        assert_eq!(answered("GET /health?full=1 HTTP/1.1\r\n"), "");
    }

    #[test]
    fn a_page_of_an_ipv6_address_is_answered_by_the_host_without_its_port() {
        let page = Stood {
            host: "[2001:db8::1]".to_owned(),
            ..status()
        };
        let mut exchange =
            Exchange::of(b"GET /health?full=1 HTTP/1.1\r\nHost: [2001:DB8:0::1]:8443\r\n\r\n");
        answer(&[page], &mut exchange).expect("answered");
        let answered = String::from_utf8_lossy(&exchange.answered);
        assert!(answered.starts_with("HTTP/1.1 200 OK\r\n"), "{answered}");
    }

    #[test]
    fn a_request_that_cannot_be_read_is_said_and_never_answered() {
        let mut broken = Exchange {
            asked: Broken,
            answered: Vec::new(),
        };
        let refused = answer(&[status()], &mut broken).expect_err("unread");
        assert_eq!(refused.kind(), std::io::ErrorKind::ConnectionReset);
        assert_eq!(broken.answered, b"");
    }

    #[test]
    fn a_page_is_asked_at_its_port_or_its_scheme_s() {
        assert_eq!(
            Page::of("https://wiki.example.org/health?full"),
            Some(Page {
                https: true,
                host: "wiki.example.org".to_owned(),
                port: 443
            })
        );
        assert_eq!(
            Page::of("HTTP://Web.Gateway.example:8080"),
            Some(Page {
                https: false,
                host: "web.gateway.example".to_owned(),
                port: 8080
            })
        );
        assert_eq!(
            Page::of("http://192.0.2.7:/"),
            Some(Page {
                https: false,
                host: "192.0.2.7".to_owned(),
                port: 80
            })
        );
        for not_one in [
            "ftp://wiki.example.org/",
            "wiki.example.org",
            "http:wiki.example.org",
            "http://:8080/",
            "http://wiki.example.org:0/",
            "http://wiki.example.org:http/",
            "http://user@wiki.example.org/",
            "http://wiki example/",
            "http://wiki_1.example/",
            // An IPv6 literal, read as one whatever its port: no host a
            // name or an IPv4 address.
            "http://[2001:db8::1]:8080/",
        ] {
            assert_eq!(Page::of(not_one), None, "{not_one}");
        }
    }
}
