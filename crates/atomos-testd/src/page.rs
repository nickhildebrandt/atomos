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

use atomos_http::{Limits, Request, Unreceived};

use crate::provider::Https;

/// The file of the world's pages, in the directory the prober writes them
/// and the world's certificate into: a `page` line each.
pub(crate) const PAGES: &str = "pages";

/// What of a request's head is read: 8 KiB of it at the most.
const HEAD: Limits = Limits {
    head: 8192,
    ..Limits::STANDARD
};

/// A page's URL, read for where it is asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Page<'a> {
    /// Whether it is `https://`.
    pub(crate) https: bool,
    /// The host the request names: the name the machine is asked for.
    pub(crate) host: &'a str,
    /// The port: the URL's, or its scheme's.
    pub(crate) port: u16,
}

impl<'a> Page<'a> {
    /// The page `url` names, where it names one: `http://` or `https://`,
    /// a host of letters, digits, dots and hyphens, and a port where it is
    /// not the scheme's.
    pub(crate) fn of(url: &'a str) -> Option<Self> {
        let (https, rest) = match url.strip_prefix("https://") {
            Some(rest) => (true, rest),
            None => (false, url.strip_prefix("http://")?),
        };
        let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) => (host, port.parse::<u16>().ok().filter(|port| *port > 0)?),
            None => (authority, if https { 443 } else { 80 }),
        };
        let named = !host.is_empty()
            && host
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b".-".contains(&byte));
        named.then_some(Self { https, host, port })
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

    /// Its `page` line again, each field escaped as the world writes it.
    pub(crate) fn line(&self) -> String {
        let escaped = |field: &str| {
            field
                .replace('\\', "\\\\")
                .replace('\t', "\\t")
                .replace('\n', "\\n")
        };
        format!(
            "page\t{}\t{}\t{}\t{}\t{}\n",
            escaped(&self.host),
            self.port,
            escaped(&self.path),
            self.status,
            escaped(&self.contains)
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
            let fields: Vec<String> = line.split('\t').map(crate::claim::unescape).collect();
            match fields.split_first() {
                Some((kind, rest)) if kind == "page" => Stood::read(rest),
                _ => None,
            }
            .ok_or_else(|| format!("{line:?} is no page"))
        })
        .collect()
}

/// One request, read from `stream` once the TLS is held, answered on it:
/// the page among `pages` its request line and its `Host` name, with the
/// status and the body it is to be answered with -- and 404 for anything
/// else.
///
/// # Errors
///
/// Where the request could not be read or the answer written.
pub(crate) fn answer(pages: &[Stood], mut stream: impl Read + Write) -> Result<(), std::io::Error> {
    // A head that does not read, or ends cut off, asks for no page.
    let request = match atomos_http::receive::<Request>(&mut stream, &HEAD) {
        Err(Unreceived::Unread(error)) => return Err(error),
        read => read.ok().flatten(),
    };
    let asked = request
        .as_ref()
        .filter(|request| request.method() == "GET")
        .map_or_default(Request::target);
    let host = request
        .as_ref()
        .and_then(|request| request.fields().text("host"))
        .map_or_default(|host| host.rsplit_once(':').map_or(host, |(name, _)| name));
    let found = pages
        .iter()
        .find(|page| page.host.eq_ignore_ascii_case(host) && page.path == asked);
    let (status, body) = found.map_or((404, "nothing here"), |page| {
        (page.status, page.contains.as_str())
    });
    // No reason phrase: one is optional, and a client ignores it (RFC 9112,
    // 4).
    let answered = format!(
        "HTTP/1.1 {status} \r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(answered.as_bytes())
        .and_then(|()| stream.flush())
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
        assert_eq!(
            asked_over_tls(
                server,
                ("status.example.net", &authority),
                "GET /health?full=1 HTTP/1.1\r\nHost: status.example.net\r\n\r\n",
            ),
            "HTTP/1.1 200 \r\nContent-Type: text/plain\r\nContent-Length: 9\r\n\
             Connection: close\r\n\r\nall\twell\\"
        );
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
        for not_one in [
            "name\tstatus.example.net\t-",
            "page\tstatus.example.net\t8443\t/\t200",
            "page\tstatus.example.net\thttps\t/\t200\t",
            "page\tstatus.example.net\t8443\t/\tOK\t",
        ] {
            assert!(stood(not_one).is_err(), "{not_one}");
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
            "HTTP/1.1 200 \r\nContent-Type: text/plain\r\nContent-Length: 9\r\n\
             Connection: close\r\n\r\nall\twell\\"
        );
        for elsewhere in [
            "GET /health HTTP/1.1\r\nHost: status.example.net\r\n\r\n",
            "GET /health?full=1 HTTP/1.1\r\nHost: wiki.example.org\r\n\r\n",
            "POST /health?full=1 HTTP/1.1\r\nHost: status.example.net\r\n\r\n",
            "GET /health?full=1 HTTP/1.1\r\n",
        ] {
            assert!(
                answered(elsewhere).starts_with("HTTP/1.1 404 \r\n")
                    && answered(elsewhere).ends_with("\r\n\r\nnothing here"),
                "{elsewhere}"
            );
        }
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
                host: "wiki.example.org",
                port: 443
            })
        );
        assert_eq!(
            Page::of("http://web.gateway.example:8080"),
            Some(Page {
                https: false,
                host: "web.gateway.example",
                port: 8080
            })
        );
        for not_one in [
            "ftp://wiki.example.org/",
            "wiki.example.org",
            "http://:8080/",
            "http://wiki.example.org:0/",
            "http://wiki.example.org:http/",
            "http://user@wiki.example.org/",
            "http://wiki example/",
        ] {
            assert_eq!(Page::of(not_one), None, "{not_one}");
        }
    }
}
