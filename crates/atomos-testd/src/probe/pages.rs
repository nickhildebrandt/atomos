// SPDX-License-Identifier: Apache-2.0

//! Pages asked of the machine as a browser there asks them: how curl is asked
//! for one, and what it printed of it -- and, where asking twice changes
//! nothing, the same page read by atomos's one client beside it, the two
//! held to read it alike: a differential of atomos-http's client machine
//! against a server outside atomos (decision 0405), Debian's nginx in the
//! `applied` project among them.

use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use atomos_cryptography::tls::GROUPS;
use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_json::Value;

use super::{Prober, RUN, as_argument, itself, tls};
use crate::answer::{Answer, Ran, Unran, content, shorten};

/// What a page is asked with: its method, and the content its request
/// carries -- its media type, and the file curl reads it from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Requested<'a> {
    /// The method, as RFC 9110 names it.
    pub(super) method: &'a str,
    /// The media type of the content, and the file it is in, where it
    /// carries any.
    pub(super) body: Option<(&'a str, &'a Path)>,
}

/// What a page's answer is held to beside its status (docs/boot/testd.md,
/// `http` and `http-node`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Held<'a> {
    /// Nothing more.
    Status,
    /// A text in its content.
    Text(&'a str),
    /// A node of its content, read as JSON, that the query selects -- one
    /// that is the value, where it says one.
    Node {
        /// The query, read.
        query: atomos_jsonpath::Query,
        /// The value a node is to be.
        value: Option<&'a str>,
    },
}

/// How curl is asked for a page: its host at the address `resolve` says,
/// given `limit` seconds, trusting `roots` where it is over TLS and offering
/// the groups every client of atomos's offers (decision 0066), through
/// Debian's curl on OpenSSL -- with the method and the content `requested`
/// says, a `HEAD` as curl asks one, for its header alone -- the page
/// printed, and its media type and its status on lines of their own after
/// it; and, over TLS, the certificates it was sent written out beside it
/// ([`tls::CURL_CERTIFICATES`]).
fn curl_asking<'a>(
    resolve: &'a str,
    limit: &'a str,
    roots: Option<&'a str>,
    url: &'a str,
    requested: &Requested<'a>,
) -> Vec<String> {
    let written = format!(
        "\\n%{{content_type}}\\n%{{http_code}}{}",
        roots.map_or("", |_| tls::CURL_CERTIFICATES)
    );
    let mut argv: Vec<String> = [
        "curl",
        "--silent",
        "--show-error",
        "--max-time",
        limit,
        "--resolve",
        resolve,
        "--output",
        "-",
        "--write-out",
        written.as_str(),
        "--curves",
        GROUPS,
    ]
    .map(str::to_owned)
    .to_vec();
    match requested.method {
        "GET" => {}
        "HEAD" => argv.push("--head".to_owned()),
        method => argv.extend(["--request".to_owned(), method.to_owned()]),
    }
    if let Some((media_type, file)) = requested.body {
        argv.extend([
            "--header".to_owned(),
            format!("Content-Type: {media_type}"),
            "--data-binary".to_owned(),
            format!("@{}", file.display()),
        ]);
    }
    if let Some(roots) = roots {
        argv.extend(["--cacert".to_owned(), roots.to_owned()]);
    }
    argv.push(url.to_owned());
    argv
}

/// What curl printed of a page, as the prober asks it to -- and atomos's
/// client as curl ([`ask`]): the page, and its media type, none where it
/// was answered with none, and its status on lines of their own after it.
fn page_said(printed: &str) -> Option<(&str, &str, u16)> {
    let (rest, code) = printed.rsplit_once('\n')?;
    let (body, media_type) = rest.rsplit_once('\n')?;
    Some((body, media_type, code.trim().parse().ok()?))
}

/// Whether a node's value is `value` as a test writes it: a string by its
/// text, a number by its value -- `value` read as a JSON number, `1`, `1.0`
/// and `1e0` alike (RFC 9535's equality) -- and `true`, `false` and `null`
/// by those words. An array or an object is no value a test writes.
pub(super) fn is_value(node: &Value, value: &str) -> bool {
    match node {
        Value::String(text) => text == value,
        Value::Number(_) => atomos_json::from_str::<Value>(value)
            .ok()
            .filter(Value::is_number)
            .is_some_and(|written| atomos_jsonpath::equal(node, &written)),
        Value::Bool(true) => value == "true",
        Value::Bool(false) => value == "false",
        Value::Null => value == "null",
        Value::Array(_) | Value::Object(_) => false,
    }
}

/// The most nodes a failure names: what an application answered is its
/// own, and a few of it say enough.
const NAMED: usize = 3;

/// The answer to a page `asked`, from what curl `printed` of it: answered
/// with `status` and holding what `held` says -- or, where not `should`,
/// answered otherwise. A node asked of is asked of an answer with the
/// status and a JSON document whichever way the test is turned: one
/// answered with another status, or with what is no JSON, holds neither
/// way.
fn judged(printed: &str, (status, held): (u16, &Held<'_>), should: bool, asked: &str) -> Answer {
    let Some((body, _, code)) = page_said(printed) else {
        return Answer::Failed(format!("{asked}: curl said no status"));
    };
    let held_text =
        |text: Option<&str>| text.map_or_else(String::new, |text| format!(", holding {text:?}"));
    let (query, value) = match held {
        Held::Status | Held::Text(_) => {
            let contains = match held {
                Held::Text(text) => Some(*text),
                _ => None,
            };
            let holds = contains.is_none_or(|text| body.contains(text));
            let wanted = format!("{status}{}", held_text(contains));
            let found = format!("{code}, {:?}", shorten(body));
            return match (should, code == status && holds) {
                (true, true) | (false, false) => Answer::Ok(content(printed)),
                (true, false) if code == status => Answer::compared(
                    false,
                    format!(
                        "{asked} is answered with {code}, and not{}",
                        held_text(contains)
                    ),
                    wanted,
                    found,
                ),
                (true, false) => Answer::compared(
                    false,
                    format!("{asked} is answered with {code}, not {status}"),
                    wanted,
                    found,
                ),
                (false, true) => Answer::compared(
                    false,
                    format!("{asked} is answered with {code}{}", held_text(contains)),
                    format!("not {wanted}"),
                    found,
                ),
            };
        }
        Held::Node { query, value } => (query, *value),
    };
    if code != status {
        return Answer::Failed(format!("{asked} is answered with {code}, not {status}"));
    }
    let document = match atomos_json::from_str::<Value>(body) {
        Ok(document) => document,
        Err(error) => {
            return Answer::Failed(format!(
                "{asked} is answered with {code}, and its content is no JSON: {}",
                atomos_error::said(&error)
            ));
        }
    };
    let nodes = match query.select(&document) {
        Ok(nodes) => nodes,
        Err(exceeded) => {
            return Answer::Failed(format!(
                "{asked}: {query}: {}",
                atomos_error::said(&exceeded)
            ));
        }
    };
    let named = |nodes: &[&atomos_jsonpath::Node<'_>]| {
        nodes
            .iter()
            .take(NAMED)
            .map(|node| format!("{} = {}", node.path, shorten(&node.value.to_string())))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let all: Vec<&atomos_jsonpath::Node<'_>> = nodes.iter().collect();
    let matching: Vec<&atomos_jsonpath::Node<'_>> = nodes
        .iter()
        .filter(|node| value.is_none_or(|value| is_value(node.value, value)))
        .collect();
    match (should, matching.is_empty(), value) {
        (true, false, _) | (false, true, _) => Answer::Ok(content(printed)),
        (true, true, Some(value)) if !all.is_empty() => Answer::Failed(format!(
            "{asked}: {query} selects {}, and none is {value:?}",
            named(&all)
        )),
        (true, true, _) => {
            Answer::Failed(format!("{asked}: {query} selects no node of its answer"))
        }
        (false, false, _) => {
            Answer::Failed(format!("{asked}: {query} selects {}", named(&matching)))
        }
    }
}

impl Prober {
    /// The page `url`, asked from `network` as a browser there asks it --
    /// its host at the machine's address on `on`, given `seconds`, with the
    /// method and content `requested` says -- answered with `status` and
    /// holding what `held` says, or, where not `should`, answered
    /// otherwise. One that is not answered at all is neither: a page that
    /// is to be answered otherwise is a server saying so. Each reader is
    /// asked by `run`, as [`crate::answer::output_within`] runs it.
    pub(super) fn browsed(
        &self,
        (network, on): (&str, &str),
        url: &str,
        requested: &Requested<'_>,
        (status, seconds, held): (u16, u32, &Held<'_>),
        should: bool,
        run: &impl Fn(&[&str], Duration) -> Result<Ran, Unran>,
    ) -> Answer {
        let unasked = |why: String| Answer::Unasked(format!("not asked: {why}"));
        let Some(page) = crate::page::Page::of(url) else {
            return unasked(format!("{url:?} is no page"));
        };
        let (from, address) = match self.approach(network, on) {
            Ok(approached) => approached,
            Err(why) => return unasked(why),
        };
        let roots = match (page.https, self.roots()) {
            (false, _) => None,
            (true, Ok(roots)) => Some(roots),
            (true, Err(why)) => return unasked(why),
        };
        let (resolve, limit) = (
            format!("{}:{}:{address}", page.host, page.port),
            seconds.to_string(),
        );
        let curl = curl_asking(&resolve, &limit, roots.as_deref(), url, requested);
        let mut argv = vec!["ip", "netns", "exec", &from.namespace];
        argv.extend(curl.iter().map(String::as_str));
        let asked = format!("{} {url} at {address} from {network}", requested.method);
        let patience = Duration::from_secs(u64::from(seconds) + 10);
        let (address, port) = (address.to_string(), page.port.to_string());
        let read = || {
            let program = itself()
                .and_then(|path| as_argument(&path))
                .map_err(Unran::Unstarted)?;
            let own = own_asking(
                (&program, &from.namespace),
                (&address, &port),
                (url, requested.method, &limit),
            );
            run(&own, patience)
        };
        // A page over TLS whose certificate names no host fails: curl
        // answered it, and the name it answered for is none.
        let ran = match run(&argv, patience) {
            Ok(ran) => match over_tls(page.https, ran, &asked) {
                Ok(ran) => Ok(ran),
                Err(unnamed) => return Answer::Failed(unnamed),
            },
            Err(why) => Err(why),
        };
        answered(
            ran,
            (!page.https).then_some(read),
            (requested.method, &asked),
            (status, held),
            should,
        )
    }
}

/// What curl came to, `ran`, asking a page `asked` -- where it is over TLS,
/// `https` -- held to the certificate it was served naming the host among
/// its subject alternative names (RFC 9525, section 2): curl, as OpenSSL's
/// client, takes the subject's common name where the certificate names no
/// DNS name there, and has no option to keep it from that; so the
/// certificate is read from what curl wrote out of it
/// ([`tls::curl_served_names`]), and a page whose certificate names none,
/// or is not read, is not answered.
fn over_tls(https: bool, ran: Ran, asked: &str) -> Result<Ran, String> {
    if !(https && ran.worked) {
        return Ok(ran);
    }
    match tls::curl_served_names(ran.complained()) {
        Some(names) if !names.is_empty() => Ok(ran),
        Some(_) => Err(format!("{asked} is not answered: {}", tls::UNNAMED)),
        None => Err(format!(
            "{asked} is not answered: no certificate the server sent is read from curl's"
        )),
    }
}

/// What a page `asked` with `method` came to: what curl printed of it,
/// `ran`, judged as [`judged`] says -- one curl could not ask fails either
/// way -- and, where `read` is handed and asking again changes nothing, a
/// `GET` or a `HEAD`, the same page read by atomos's one client beside it
/// (`ask-page`, [`ask`]): a page the two read apart fails whichever way
/// the claim is turned, saying where they part.
fn answered(
    ran: Result<Ran, Unran>,
    read: Option<impl FnOnce() -> Result<Ran, Unran>>,
    (method, asked): (&str, &str),
    (status, held): (u16, &Held<'_>),
    should: bool,
) -> Answer {
    let ran = match ran {
        Ok(ran) if ran.worked => ran,
        Ok(ran) => return unfetched(ran.code(), &ran.said, asked),
        Err(why) => return why.into(),
    };
    let judgement = judged(&ran.printed, (status, held), should, asked);
    let Some(read) = read.filter(|_| matches!(method, "GET" | "HEAD")) else {
        return judgement;
    };
    let own = match read() {
        Ok(own) if own.worked => own.printed,
        Ok(own) => {
            return Answer::Failed(format!(
                "{asked} is answered to curl, and atomos's client did not read it: {}",
                own.complained().trim()
            ));
        }
        Err(why) => return Answer::Failed(why.into()),
    };
    match agreed(&ran.printed, &own, method) {
        Ok(()) => judgement,
        Err(why) => Answer::Failed(format!(
            "{asked} is read apart by curl and atomos's client: {why}"
        )),
    }
}

/// The answer to a page `asked` that curl fetched none of, by the status
/// it exited with, `code` (curl(1), "EXIT CODES"), said with its line of
/// why, `curl: (N) ...`, from what it `said` -- after what it printed, where
/// that ends in no line break: the `000` its `--write-out` says of no
/// status. Turned away where it could not connect -- refused, or no route
/// to the host, an ICMP unreachable -- where the server closed or reset the
/// connection with nothing said, or where TLS's handshake failed (7, 52,
/// 55, 56, 35); unanswered where its time ran out (28); failed otherwise,
/// a certificate refused among them (60).
fn unfetched(code: Option<i32>, said: &str, asked: &str) -> Answer {
    let line = said
        .lines()
        .find_map(|line| line.find("curl: (").map(|at| &line[at..]))
        .unwrap_or("curl failed");
    let why = format!("{asked} is not answered: {line}");
    match code {
        Some(7 | 35 | 52 | 55 | 56) => Answer::Refused(why),
        Some(28) => Answer::Silent(why),
        _ => Answer::Failed(why),
    }
}

/// Whether atomos's client read a page as curl did, from what each
/// `printed` of it ([`page_said`]): the same status, the same media type
/// and -- but for a `HEAD`, where curl prints the header it was answered
/// with in place of a content -- the same content; where they part, if
/// not. Never a byte of the content: a page is the application's own.
fn agreed(curl: &str, own: &str, method: &str) -> Result<(), String> {
    let (Some((curl_body, curl_type, curl_status)), Some((own_body, own_type, own_status))) =
        (page_said(curl), page_said(own))
    else {
        return Err("one of the two said no status".to_owned());
    };
    if curl_status != own_status {
        return Err(format!(
            "curl read the status {curl_status}, atomos's client {own_status}"
        ));
    }
    if curl_type != own_type {
        return Err(format!(
            "curl read the media type {curl_type:?}, atomos's client {own_type:?}"
        ));
    }
    if method != "HEAD" && curl_body != own_body {
        return Err(format!(
            "curl read a content of {} bytes, atomos's client one of {} that is not the same",
            curl_body.len(),
            own_body.len()
        ));
    }
    Ok(())
}

/// How atomos's client is asked for a page beside curl: as `program`, this
/// daemon again, inside `namespace`, where curl is asked -- connecting to
/// the machine's `address` at the page's `port` whatever host the page
/// names, as curl's `--resolve` has it -- for `url` with `method`, given
/// `seconds` (`ask-page`, [`ask`]).
fn own_asking<'a>(
    (program, namespace): (&'a str, &'a str),
    (address, port): (&'a str, &'a str),
    (url, method, seconds): (&'a str, &'a str, &'a str),
) -> [&'a str; 11] {
    [
        "ip", "netns", "exec", namespace, program, "ask-page", address, port, url, method, seconds,
    ]
}

/// The most bytes of a page atomos's client reads beside curl: far past
/// any page a project's test asks of its application.
const READ_AT_MOST: u64 = 16 << 20;

/// A page asked through atomos's one client ([`atomos_https::Client`]) as
/// the prober asks it beside curl (`ask-page`): `arguments` the machine's
/// address, the page's port -- connected to whatever host the page names
/// -- the page, `GET` or `HEAD`, and the seconds it is given; printed on
/// `out` as the prober has curl print one ([`curl_asking`]): its content,
/// and its media type and status on lines of their own after it. The page
/// is the machine under test's, certified in the world by the world's own
/// authority, which no revocation list names: nothing is judged by one
/// ([`Unchecked::TestAuthority`]).
///
/// # Errors
///
/// Arguments that are no such request, a method asking again would
/// change, a page not answered or not read whole within its bound, and
/// output that could not be written.
pub(crate) fn ask(arguments: &[String], out: &mut impl Write) -> Result<(), String> {
    let [address, port, url, method, seconds] = arguments else {
        return Err(format!(
            "{arguments:?} are no address, port, page, method and seconds"
        ));
    };
    let (Ok(address), Ok(port), Ok(seconds)) = (
        address.parse::<IpAddr>(),
        port.parse::<u16>(),
        seconds.parse::<u64>(),
    ) else {
        return Err(format!(
            "{address:?}, {port:?} and {seconds:?} are no address, port and seconds"
        ));
    };
    let within = Duration::from_secs(seconds);
    #[expect(
        clippy::disallowed_methods,
        reason = "a page the prober reads beside curl, its host connected to the machine's address curl is handed: CONTRIBUTING.md §5d rule 38"
    )]
    let client = atomos_https::Client::connecting_to(
        atomos_http_agent::policy::PAGES,
        SocketAddr::new(address, port),
        Checked::Not(Unchecked::TestAuthority),
    )
    .reaching(url);
    let request = match method.as_str() {
        "GET" => client.get(url),
        "HEAD" => client.head(url),
        other => {
            return Err(format!(
                "{other} is asked by curl alone: asking it again would change what it asks"
            ));
        }
    };
    let answer = request
        .within(within)
        .call(atomos_http_agent::Bound::new(READ_AT_MOST, within))
        .map_err(|failure| atomos_error::said(&failure))?;
    let status = answer.status();
    let media_type = answer.header("Content-Type").unwrap_or_default().to_owned();
    let content = answer
        .read()
        .map_err(|unread| atomos_error::said(&unread))?;
    out.write_all(&content)
        .and_then(|()| write!(out, "\n{media_type}\n{status}"))
        .map_err(|error| atomos_error::said(&error))
}

/// Where the content of a page's request is written for curl to read:
/// one file, a claim being asked one at a time.
pub(super) fn body_file() -> std::path::PathBuf {
    Path::new(RUN).join("request-body")
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_http::Request;
    use atomos_json::json;
    use atomos_testkit::http::{self, Asked, Cut, Origin, Server, Settings};
    use atomos_testkit::listening::{self, Transport};
    use atomos_testkit::timeout::Timeout;

    use super::{
        Held, Requested, agreed, answered, ask, curl_asking, is_value, judged, over_tls,
        own_asking, page_said,
    };
    use crate::answer::{Answer, Ran, Unran, content, ran_once};
    use crate::probe::tests::{side, standing};
    use crate::probe::tls::UNNAMED;
    use crate::probe::tls::s_client_asking;
    use crate::probe::tls::tests::{issued, openssl_certified, openssl_serving};
    use crate::probe::{Address, Internet, Stand};

    /// A page asked as GET, carrying nothing.
    const GET: Requested<'static> = Requested {
        method: "GET",
        body: None,
    };

    #[test]
    fn a_page_is_judged_by_its_status_and_text_either_way_with_both_values() {
        // Technique: partition -- each way a page may be meant and answered.
        // Oracle: docs/boot/testd.md's `http` row: held as asked, and both
        // the status and text asked for and what came said otherwise.
        let asked = "https://shop.example/ at 10.0.0.1 from lan";
        let at = |contains: Option<&str>, should, (code, body): (u16, &str)| {
            let held = contains.map_or(Held::Status, Held::Text);
            judged(
                &format!("{body}\ntext/html\n{code}"),
                (200, &held),
                should,
                asked,
            )
        };
        // Held, by what curl printed whole: the page and its status.
        assert_eq!(
            at(Some("Shop"), true, (200, "<h1>Shop</h1>")),
            Answer::Ok(content("<h1>Shop</h1>\ntext/html\n200"))
        );
        assert_eq!(
            at(None, false, (403, "no")),
            Answer::Ok(content("no\ntext/html\n403"))
        );
        assert_eq!(
            at(Some("Shop"), true, (200, "<h1>Closed</h1>")),
            Answer::compared(
                false,
                format!("{asked} is answered with 200, and not, holding \"Shop\""),
                "200, holding \"Shop\"".to_owned(),
                "200, \"<h1>Closed</h1>\"".to_owned()
            )
        );
        assert_eq!(
            at(None, true, (404, "gone")),
            Answer::compared(
                false,
                format!("{asked} is answered with 404, not 200"),
                "200".to_owned(),
                "404, \"gone\"".to_owned()
            )
        );
        assert_eq!(
            at(None, false, (200, "open")),
            Answer::compared(
                false,
                format!("{asked} is answered with 200"),
                "not 200".to_owned(),
                "200, \"open\"".to_owned()
            )
        );
        // A page with no content, held to its status alone.
        assert_eq!(
            judged("\n\n204", (204, &Held::Status), true, "HEAD /x"),
            Answer::Ok(content("\n\n204"))
        );
    }

    #[test]
    fn what_curl_printed_is_the_page_and_its_media_type_and_status_after_it() {
        assert_eq!(
            page_said("<p>ok</p>\nsecond line\ntext/html\n200"),
            Some(("<p>ok</p>\nsecond line", "text/html", 200))
        );
        assert_eq!(page_said("\n\n404"), Some(("", "", 404)));
        assert_eq!(page_said("no media type\n200"), None);
        assert_eq!(page_said("no status"), None);
        assert_eq!(page_said("\n\nnone"), None);
    }

    #[test]
    fn curl_offers_the_groups_every_client_of_atomos_s_offers() {
        // Told the one list (decision 0066), never left to its default;
        // the roots it trusts where there are any, and the URL last.
        let argv = curl_asking(
            "site.example:443:10.0.0.1",
            "5",
            Some("/roots.pem"),
            "https://x/",
            &GET,
        );
        let curves = argv.iter().position(|word| *word == "--curves");
        assert_eq!(
            curves.and_then(|at| argv.get(at + 1)).map(String::as_str),
            Some(atomos_cryptography::tls::GROUPS)
        );
        assert_eq!(
            argv[argv.len() - 3..],
            ["--cacert", "/roots.pem", "https://x/"]
        );
    }

    #[test]
    #[ignore = "an oracle: needs busybox's httpd and curl, and the mechanism stage runs it"]
    fn the_page_is_asked_as_curl_answers_it() {
        // The prober's own arguments, against a server: the host the URL
        // names asked at the address the test says, a page that is there
        // and one that is not, and a port nothing answers on.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-page-")
            .tempdir()
            .expect("a directory of the test's own");
        let root = temporary.path();
        std::fs::write(root.join("index.html"), "a page of the operator's\n").expect("a page");
        let (mut server, port) = listening::started(
            Transport::Tcp,
            |port| {
                atomos_testkit::run::command("busybox")
                    .args(["httpd", "-f", "-p", &format!("127.0.0.1:{port}"), "-h"])
                    .arg(root)
                    .spawn()
            },
            std::process::Child::id,
        )
        .expect("busybox's httpd listens on a port of its own");
        // Asked once each: the server listens before anything is asked.
        let asked = |port: u16, path: &str| {
            let resolve = format!("wiki.example:{port}:127.0.0.1");
            let url = format!("http://wiki.example:{port}{path}");
            let argv = curl_asking(&resolve, "5", None, &url, &GET);
            let out = atomos_testkit::run::command(&argv[0])
                .args(&argv[1..])
                .output()
                .expect("curl runs");
            (
                out.status.success(),
                String::from_utf8_lossy(&out.stdout).into_owned(),
            )
        };
        let (worked, there) = asked(port, "/");
        let (_, missing) = asked(port, "/missing");
        let _ = server.kill();
        let _ = server.wait();
        // How curl fails where nothing listens -- what the prober is asked
        // here, not whether the server ended, which its reaping says -- on a
        // port held where nothing listens: the server's own, given up, could
        // be another test's by now, and answer.
        let (_held, refusing) = listening::refusing();
        let (nobody, _) = asked(refusing.port(), "/");
        assert!(worked, "{there}");
        assert_eq!(
            page_said(&there).map(|(page, _, status)| (page, status)),
            Some(("a page of the operator's\n", 200))
        );
        assert_eq!(page_said(&missing).map(|(_, _, status)| status), Some(404));
        assert!(!nobody, "nothing answers where nothing listens");
    }

    /// Verifies: REQ-CRYPTO-278. Technique: decision table. Oracle:
    /// specification, RFC 9525 section 2. A page curl was answered over TLS
    /// is answered where the certificate curl wrote out names the host
    /// among its subject alternative names, and not answered -- either way
    /// the claim is turned -- where it names none or is not read; a page in
    /// the clear, or one curl was not answered, is as curl came to it.
    #[test]
    fn a_page_over_tls_is_answered_by_its_certificate_s_alternative_names_alone() {
        let asked = "GET https://wiki.example/ at 10.0.0.1 from lan";
        let complaining = |said: &str, ends: &str| {
            ran_once(
                &[
                    "sh",
                    "-c",
                    "printf '%s' \"$0\" >&2; exit \"$1\"",
                    said,
                    ends,
                ],
                Timeout::Start.duration(),
            )
            .expect("sh runs")
        };
        let named = format!("1\n{}", issued(&["wiki.example"]).1);
        let unnamed = format!("1\n{}", issued(&[]).1);
        assert!(over_tls(true, complaining(&named, "0"), asked).is_ok());
        assert_eq!(
            over_tls(true, complaining(&unnamed, "0"), asked).map(|_| ()),
            Err(format!("{asked} is not answered: {UNNAMED}"))
        );
        assert_eq!(
            over_tls(true, complaining("0\n", "0"), asked).map(|_| ()),
            Err(format!(
                "{asked} is not answered: no certificate the server sent is read from curl's"
            ))
        );
        for (https, ends) in [(false, "0"), (true, "1")] {
            let ran =
                over_tls(https, complaining(&unnamed, ends), asked).expect("as curl came to it");
            assert_eq!(ran.worked, ends == "0");
        }
    }

    /// Verifies: REQ-CRYPTO-278. Technique: equivalence partitioning.
    /// Oracle: reference, OpenSSL's `s_server`, asked by curl. The prober's
    /// own arguments over TLS: a page whose certificate names the host among
    /// its subject alternative names answered; one whose certificate names
    /// it in its common name alone -- which curl itself takes -- not.
    #[test]
    #[ignore = "an oracle: needs curl and openssl's command, and the mechanism stage runs it"]
    fn a_page_over_tls_is_asked_as_curl_meets_its_certificate() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-page-tls-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let asked = |served: &(std::path::PathBuf, std::path::PathBuf)| {
            let (mut server, port) = openssl_serving(served);
            let (resolve, url) = (
                format!("wiki.example:{port}:127.0.0.1"),
                format!("https://wiki.example:{port}/"),
            );
            let roots = served.0.display().to_string();
            let argv = curl_asking(&resolve, "5", Some(&roots), &url, &GET);
            let ran = crate::answer::output_within(
                &argv.iter().map(String::as_str).collect::<Vec<_>>(),
                Timeout::Start.duration(),
            )
            .expect("curl runs");
            let _ = server.kill();
            let _ = server.wait();
            ran
        };
        let named = asked(&openssl_certified(at, "named", "wiki.example", true));
        let common = asked(&openssl_certified(at, "common", "wiki.example", false));
        assert!(
            named.worked && common.worked,
            "{}\n{}",
            named.said,
            common.said
        );
        assert!(over_tls(true, named, "wiki.example").is_ok());
        assert_eq!(
            over_tls(true, common, "wiki.example").map(|_| ()),
            Err(format!("wiki.example is not answered: {UNNAMED}"))
        );
    }

    #[test]
    fn a_page_or_a_certificate_nobody_answers_fails_in_its_time() {
        // A server that takes the connection and says nothing -- the kernel
        // accepts for a listener that never does. curl gives up at the
        // limit it is handed and fails; OpenSSL's client waits on, and the
        // limit a probe is run under ends it, which the claim takes as
        // failed. Neither holds, and neither waits past its time.
        let silent = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = silent.local_addr().expect("its address").port();
        let resolve = format!("silent.example:{port}:127.0.0.1");
        let url = format!("http://silent.example:{port}/");
        let started = std::time::Instant::now();
        let curl = curl_asking(&resolve, "1", None, &url, &GET);
        let paged = crate::answer::output_within(
            &curl.iter().map(String::as_str).collect::<Vec<_>>(),
            Timeout::Start.duration(),
        );
        assert!(
            paged.as_ref().is_ok_and(|ran| !ran.worked),
            "curl, given a second: {:?}",
            paged.map(|ran| ran.said)
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
        // Its time run out: no answer.
        let (code, said) =
            paged.map_or_else(|_| (None, String::new()), |ran| (ran.code(), ran.said));
        assert!(
            matches!(super::unfetched(code, &said, "GET /"), Answer::Silent(_)),
            "{code:?} {said}"
        );
        let connect = format!("127.0.0.1:{port}");
        let started = std::time::Instant::now();
        let certified = crate::answer::output_within(
            &s_client_asking(
                &connect,
                "silent.example",
                "/etc/ssl/certs/ca-certificates.crt",
            ),
            std::time::Duration::from_secs(1),
        );
        assert!(
            certified.is_err(),
            "openssl's client: {:?}",
            certified.map(|ran| ran.said)
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
        // Ended by the limit it was run under: no answer either.
        assert!(matches!(
            certified.map_or_else(Answer::from, |_| Answer::Ok(content(""))),
            Answer::Silent(_)
        ));
        drop(silent);
    }

    #[test]
    fn a_page_curl_could_not_fetch_is_refused_unanswered_or_failed_as_its_exit_status_says() {
        // Technique: partition -- curl's exit statuses for a page fetched
        // none of, as curl 8 prints them with `--show-error`. Oracle:
        // curl(1)'s EXIT CODES and the outcome rules (M3.226): a
        // connection refused, reset or closed, an ICMP unreachable and a
        // failed handshake turn the asker away, a time run out is no
        // answer, a certificate refused is another answer.
        let asked = "GET https://shop.example/ at 10.0.0.1 from lan";
        for (code, line) in [
            (
                7,
                "curl: (7) Failed to connect to shop.example port 443 after 0 ms: Couldn't \
                 connect to server",
            ),
            (
                7,
                "curl: (7) Failed to connect to shop.example port 443 after 3 ms: No route to \
                 host",
            ),
            (56, "curl: (56) Recv failure: Connection reset by peer"),
            (52, "curl: (52) Empty reply from server"),
            (
                35,
                "curl: (35) OpenSSL/3.5.1: error:0A000410:SSL routines::sslv3 alert handshake \
                 failure",
            ),
        ] {
            assert_eq!(
                super::unfetched(Some(code), line, asked),
                Answer::Refused(format!("{asked} is not answered: {line}"))
            );
        }
        let timed_out =
            "curl: (28) Operation timed out after 5001 milliseconds with 0 bytes received";
        // Alone on its line, and after the `000` its `--write-out` printed
        // with no line break after it.
        for said in [format!("\n{timed_out}\n"), format!("000{timed_out}\n")] {
            assert_eq!(
                super::unfetched(Some(28), &said, asked),
                Answer::Silent(format!("{asked} is not answered: {timed_out}"))
            );
        }
        let unverified = "curl: (60) SSL certificate problem: unable to get local issuer \
                          certificate";
        assert_eq!(
            super::unfetched(Some(60), unverified, asked),
            Answer::Failed(format!("{asked} is not answered: {unverified}"))
        );
        // A curl a signal ended said no status: another answer.
        assert_eq!(
            super::unfetched(None, "", asked),
            Answer::Failed(format!("{asked} is not answered: curl failed"))
        );
    }

    /// Requirement M3.150 (`method`, `body`), the oracle curl's own options
    /// (curl(1)): GET is curl's own and said by nothing; HEAD is asked as
    /// curl asks one, `--head`, for the header alone; any other method by
    /// `--request`; a body as its bytes from its file, with its media type.
    #[test]
    fn a_request_is_asked_with_its_method_and_its_content() {
        let asked = |requested: &Requested<'_>| {
            curl_asking("x:80:10.0.0.1", "5", None, "http://x/", requested)
        };
        let get = asked(&GET);
        assert!(
            !get.iter()
                .any(|word| word == "--request" || word == "--head")
        );
        assert!(
            asked(&Requested {
                method: "HEAD",
                body: None
            })
            .contains(&"--head".to_owned())
        );
        let put = asked(&Requested {
            method: "PUT",
            body: Some(("application/json", Path::new("/run/body"))),
        });
        let words: Vec<&str> = put.iter().map(String::as_str).collect();
        let request = words
            .iter()
            .position(|word| *word == "--request")
            .expect("--request");
        assert_eq!(words[request + 1], "PUT");
        let header = words
            .iter()
            .position(|word| *word == "--header")
            .expect("--header");
        assert_eq!(
            words[header..header + 4],
            [
                "--header",
                "Content-Type: application/json",
                "--data-binary",
                "@/run/body"
            ]
        );
        assert_eq!(words.last(), Some(&"http://x/"));
    }

    /// Equivalence partitions of a node's value against what a test writes
    /// (RFC 9535's equality for numbers, the words of JSON's literals): a
    /// string by its text, a number by its value however it is written, a
    /// literal by its word; an array or an object never.
    #[test]
    fn a_node_is_a_value_by_its_text_its_number_or_its_word() {
        assert!(is_value(&json!("ok"), "ok"));
        assert!(!is_value(&json!("ok"), "\"ok\""));
        assert!(is_value(&json!("1"), "1"), "a string by its text");
        assert!(is_value(&json!(0.25), "0.25"));
        assert!(is_value(&json!(1), "1.0") && is_value(&json!(1), "1e0"));
        assert!(!is_value(&json!(1), "one") && !is_value(&json!(1), "\"1\""));
        assert!(is_value(&json!(true), "true") && !is_value(&json!(true), "false"));
        assert!(is_value(&json!(false), "false") && !is_value(&json!(false), "true"));
        assert!(is_value(&json!(null), "null") && !is_value(&json!(null), ""));
        assert!(!is_value(&json!([1]), "[1]") && !is_value(&json!({"a": 1}), "{}"));
    }

    /// What `judged` makes of an answer curl printed, for a query.
    fn node(printed: &str, path: &str, value: Option<&str>, should: bool) -> Answer {
        let query = atomos_jsonpath::Query::read(path).expect("a query");
        judged(
            printed,
            (200, &Held::Node { query, value }),
            should,
            "PUT /x",
        )
    }

    /// Requirement M3.150 (`json`, `value`): equivalence partitions and
    /// boundaries of the selection -- none, one, many -- each way the test
    /// is turned, the oracle RFC 9535's selection and the kind's table in
    /// docs/schema/README.md.
    #[test]
    fn a_node_of_the_answer_is_asked_by_its_query_and_its_value() {
        let answer = "{\"state\":\"ok\",\"items\":[{\"n\":1},{\"n\":2}]}\napplication/json\n200";
        let held = Answer::Ok(content(answer));
        assert_eq!(node(answer, "$.state", None, true), held);
        assert_eq!(node(answer, "$.state", Some("ok"), true), held);
        assert_eq!(
            node(answer, "$.items[*].n", Some("2"), true),
            held,
            "one of many"
        );
        assert_eq!(
            node(answer, "$.missing", None, true),
            Answer::Failed("PUT /x: $.missing selects no node of its answer".to_owned())
        );
        assert_eq!(
            node(answer, "$.state", Some("down"), true),
            Answer::Failed(
                "PUT /x: $.state selects $['state'] = \"ok\", and none is \"down\"".to_owned()
            )
        );
        assert_eq!(node(answer, "$.missing", None, false), held);
        assert_eq!(node(answer, "$.state", Some("down"), false), held);
        assert_eq!(
            node(answer, "$.state", Some("ok"), false),
            Answer::Failed("PUT /x: $.state selects $['state'] = \"ok\"".to_owned())
        );
    }

    /// Equivalence partition of an answer that is no evidence of a node:
    /// another status, or content that is no JSON, fails either way.
    #[test]
    fn a_node_is_asked_of_an_answer_with_its_status_and_json_alone() {
        for should in [true, false] {
            assert_eq!(
                node("{}\n\n500", "$.x", None, should),
                Answer::Failed("PUT /x is answered with 500, not 200".to_owned())
            );
            assert!(matches!(
                node("<html>\ntext/html\n200", "$.x", None, should),
                Answer::Failed(why) if why.starts_with("PUT /x is answered with 200, and its content is no JSON: ")
            ));
            assert_eq!(
                node("no status", "$.x", None, should),
                Answer::Failed("PUT /x: curl said no status".to_owned())
            );
        }
    }

    /// Requirement M3.150, end to end through Debian's curl as the oracle
    /// of what is sent: a server of the test's own records the request it
    /// is sent -- method, media type, content -- and answers a JSON
    /// document, which the query is asked of.
    #[test]
    #[ignore = "an oracle: needs curl, and the mechanism stage runs it"]
    fn a_put_with_its_content_reaches_the_server_and_its_json_answer_is_asked() {
        let server = Server::start(
            |_: &Asked<'_>| {
                http::Answer::new(201)
                    .with("Content-Type", "application/json")
                    .with_body(b"{\"offset\":0.25}".to_vec())
            },
            Settings::closing("the sensor"),
        );
        let port = server.address().port();
        let temporary = tempfile::tempdir().expect("a directory");
        let file = temporary.path().join("calibration.json");
        std::fs::write(&file, b"{\"offset\": 0.25}\n").expect("the content");
        let resolve = format!("sensor.example:{port}:127.0.0.1");
        let url = format!("http://sensor.example:{port}/calibration");
        let curl = curl_asking(
            &resolve,
            "10",
            None,
            &url,
            &Requested {
                method: "PUT",
                body: Some(("application/json", &file)),
            },
        );
        let ran = crate::answer::output_within(
            &curl.iter().map(String::as_str).collect::<Vec<_>>(),
            Timeout::Start.duration(),
        )
        .expect("curl runs");
        assert!(ran.worked, "{}", ran.said);
        let (head, body) = heard(&server);
        assert_eq!((head.method(), head.target()), ("PUT", "/calibration"));
        assert_eq!(
            head.fields().text("Content-Type"),
            Some("application/json"),
            "{head:?}"
        );
        assert_eq!(body, b"{\"offset\": 0.25}\n");
        let query = atomos_jsonpath::Query::read("$.offset").expect("a query");
        assert_eq!(
            judged(
                &ran.printed,
                (
                    201,
                    &Held::Node {
                        query,
                        value: Some("0.25")
                    }
                ),
                true,
                "PUT"
            ),
            Answer::Ok(content(&ran.printed))
        );
    }

    /// A page as curl prints it: its content, its media type, its status.
    const PAGE: &str = "{\"state\":\"up\"}\napplication/json\n200";

    /// What a command printing `text` ran as: a page as curl or atomos's
    /// client printed it, as the prober runs either.
    fn printed(text: &str) -> Result<Ran, Unran> {
        ran_once(&["printf", "%s", text], Timeout::Start.duration())
    }

    /// A command that fails, complaining: `printf` asked to print nothing.
    fn failing() -> Result<Ran, Unran> {
        ran_once(&["printf"], Timeout::Start.duration())
    }

    /// Requirement: decision 0405's differential -- atomos's client reads
    /// a page as a client outside atomos does. Partitions, the oracle
    /// curl's own print: read alike; apart by status, by media type, by
    /// content; a `HEAD`'s content, which curl prints as the header it was
    /// answered with, never compared; either saying no status.
    #[test]
    fn curl_and_atomos_s_client_are_held_to_read_a_page_alike() {
        assert_eq!(agreed(PAGE, PAGE, "GET"), Ok(()));
        assert_eq!(
            agreed(PAGE, "{\"state\":\"up\"}\napplication/json\n500", "GET"),
            Err("curl read the status 200, atomos's client 500".to_owned())
        );
        assert_eq!(
            agreed(PAGE, "{\"state\":\"up\"}\ntext/plain\n200", "GET"),
            Err(
                "curl read the media type \"application/json\", atomos's client \"text/plain\""
                    .to_owned()
            )
        );
        assert_eq!(
            agreed(PAGE, "{\"state\":\"down\"}\napplication/json\n200", "GET"),
            Err(
                "curl read a content of 14 bytes, atomos's client one of 16 that is not the same"
                    .to_owned()
            )
        );
        assert_eq!(
            agreed(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n\napplication/json\n200",
                "\napplication/json\n200",
                "HEAD"
            ),
            Ok(())
        );
        assert_eq!(
            agreed(PAGE, "no status", "GET"),
            Err("one of the two said no status".to_owned())
        );
    }

    /// Requirement: decision 0405's differential, in the claim. Partitions
    /// of what curl and atomos's client came to: read alike, the claim is
    /// curl's judgement either way it is turned; read apart, or not read by
    /// atomos's client at all, it fails either way; a method asking again
    /// would change, or a page no reader is handed for, is curl's alone;
    /// one curl could not ask fails before atomos's client is asked.
    #[test]
    fn a_page_curl_reads_is_read_again_by_atomos_s_client_where_asking_again_changes_nothing() {
        let asked = "GET http://router.example:8080/state at 10.0.0.1 from lan";
        let held = Held::Text("up");
        let never = None::<fn() -> Result<Ran, Unran>>;
        for should in [true, false] {
            assert_eq!(
                answered(
                    printed(PAGE),
                    Some(|| printed(PAGE)),
                    ("GET", asked),
                    (200, &held),
                    should
                ),
                judged(PAGE, (200, &held), should, asked)
            );
            assert_eq!(
                answered(
                    printed(PAGE),
                    Some(|| printed("{\"state\":\"up\"}\napplication/json\n500")),
                    ("GET", asked),
                    (200, &held),
                    should
                ),
                Answer::Failed(format!(
                    "{asked} is read apart by curl and atomos's client: curl read the status \
                     200, atomos's client 500"
                ))
            );
        }
        let unread = answered(
            printed(PAGE),
            Some(failing),
            ("HEAD", asked),
            (200, &held),
            true,
        );
        assert!(
            matches!(&unread, Answer::Failed(why) if why.starts_with(&format!(
                "{asked} is answered to curl, and atomos's client did not read it: printf: "
            ))),
            "{unread:?}"
        );
        assert_eq!(
            answered(
                printed(PAGE),
                Some(|| Err(Unran::Unstarted("where this daemon is: gone".to_owned()))),
                ("GET", asked),
                (200, &held),
                true
            ),
            Answer::Failed("where this daemon is: gone".to_owned())
        );
        // Asked once: a failing reader is never asked.
        assert_eq!(
            answered(
                printed(PAGE),
                Some(failing),
                ("PUT", asked),
                (200, &held),
                true
            ),
            Answer::Ok(content(PAGE))
        );
        assert_eq!(
            answered(printed(PAGE), never, ("GET", asked), (200, &held), true),
            Answer::Ok(content(PAGE))
        );
        assert_eq!(
            answered(failing(), Some(failing), ("GET", asked), (200, &held), true),
            Answer::Failed(format!("{asked} is not answered: curl failed"))
        );
        assert_eq!(
            answered(
                Err(Unran::Unstarted("ip could not be run".to_owned())),
                never,
                ("GET", asked),
                (200, &held),
                true
            ),
            Answer::Failed("ip could not be run".to_owned())
        );
    }

    #[test]
    fn atomos_s_client_is_asked_where_curl_is_at_the_address_curl_resolves_to() {
        assert_eq!(
            own_asking(
                ("/usr/lib/atomos/atomos-testd", "probe0"),
                ("10.0.0.1", "8080"),
                ("http://router.example:8080/state", "GET", "5")
            ),
            [
                "ip",
                "netns",
                "exec",
                "probe0",
                "/usr/lib/atomos/atomos-testd",
                "ask-page",
                "10.0.0.1",
                "8080",
                "http://router.example:8080/state",
                "GET",
                "5"
            ]
        );
    }

    /// A server of the test's own, a configuration of atomos-testkit's one
    /// server: each request answered with `answer`.
    fn answering(answer: http::Answer) -> Server<impl Origin> {
        Server::start(
            move |_: &Asked<'_>| answer.clone(),
            Settings::closing("the page's server"),
        )
    }

    /// The one request `server` heard: its head and its body.
    fn heard(server: &Server<impl Origin>) -> (Request, Vec<u8>) {
        server.record(|record| {
            assert_eq!(record.exchanges.len(), 1, "{record:?}");
            let exchange = &record.exchanges[0];
            (exchange.request.clone(), exchange.body.clone())
        })
    }

    /// `ask` with `arguments`, printing on `out`.
    fn asked(arguments: &[&str], out: &mut impl std::io::Write) -> Result<(), String> {
        let arguments: Vec<String> = arguments.iter().map(|word| (*word).to_owned()).collect();
        ask(&arguments, out)
    }

    /// Requirement: decision 0405's differential, its client's half -- a
    /// page read by atomos's one client printed as curl prints it, the
    /// page's host connected to the address the prober names. Partitions:
    /// a `GET` with a content and its media type; a `HEAD`, answered with
    /// no media type.
    #[test]
    fn atomos_s_client_prints_a_page_as_curl_prints_it() {
        let server = answering(
            http::Answer::new(200)
                .with("Content-Type", "application/json")
                .with_body(b"{\"state\":\"up\"}".to_vec()),
        );
        let port = server.address().port();
        let (port, url) = (
            port.to_string(),
            format!("http://router.example:{port}/state"),
        );
        let mut out = Vec::new();
        assert_eq!(
            asked(&["127.0.0.1", &port, &url, "GET", "10"], &mut out),
            Ok(())
        );
        assert_eq!(String::from_utf8_lossy(&out), PAGE);
        let (head, _) = heard(&server);
        assert_eq!((head.method(), head.target()), ("GET", "/state"));
        let server = answering(http::Answer::new(204));
        let port = server.address().port();
        let (port, url) = (port.to_string(), format!("http://router.example:{port}/"));
        let mut out = Vec::new();
        assert_eq!(
            asked(&["127.0.0.1", &port, &url, "HEAD", "10"], &mut out),
            Ok(())
        );
        assert_eq!(String::from_utf8_lossy(&out), "\n\n204");
        let (head, _) = heard(&server);
        assert_eq!((head.method(), head.target()), ("HEAD", "/"));
    }

    /// Partitions of what atomos's client cannot do, each said: arguments
    /// that are none, a method asking again would change, a port nothing
    /// listens on, a content cut short of its length, and output that takes
    /// nothing.
    #[test]
    fn a_page_atomos_s_client_cannot_ask_read_or_print_is_said_why() {
        let mut out = Vec::new();
        assert_eq!(
            asked(&["127.0.0.1"], &mut out),
            Err("[\"127.0.0.1\"] are no address, port, page, method and seconds".to_owned())
        );
        assert_eq!(
            asked(&["here", "80", "http://x/", "GET", "5"], &mut out),
            Err("\"here\", \"80\" and \"5\" are no address, port and seconds".to_owned())
        );
        assert_eq!(
            asked(&["127.0.0.1", "80", "http://x/", "PUT", "5"], &mut out),
            Err("PUT is asked by curl alone: asking it again would change what it asks".to_owned())
        );
        let (_held, refusing) = listening::refusing();
        let refused = asked(
            &[
                "127.0.0.1",
                &refusing.port().to_string(),
                "http://x/",
                "GET",
                "5",
            ],
            &mut out,
        );
        assert!(
            refused
                .as_ref()
                .is_err_and(|why| why.starts_with("no connection to x:80 could be made: ")),
            "{refused:?}"
        );
        // Ten bytes said, two sent, and the connection closed.
        let server = answering(
            http::Answer::new(200)
                .with_body(b"abcdefghij".to_vec())
                .cut_after(2, Cut::Closed),
        );
        let port = server.address().port().to_string();
        let cut = asked(&["127.0.0.1", &port, "http://x/", "GET", "10"], &mut out);
        assert!(cut.is_err(), "{cut:?}");
        drop(server);
        let server = answering(http::Answer::new(204));
        let port = server.address().port().to_string();
        // Output that takes nothing: a buffer of no bytes.
        let unprinted = asked(
            &["127.0.0.1", &port, "http://x/", "GET", "10"],
            &mut std::io::Cursor::new([0_u8; 0]),
        );
        drop(server);
        assert!(
            unprinted
                .as_ref()
                .is_err_and(|why| why.starts_with("failed to write whole buffer")),
            "{unprinted:?}"
        );
        assert!(out.is_empty(), "nothing printed of a page not read");
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// A page is asked only from a network the prober stands on, of a machine whose address
    /// there is known, and over TLS only where the prober has the instance's root to trust it
    /// by (Q-198); otherwise the claim fails as not asked, saying why.
    ///
    /// The cases: of the reasons nothing is asked -- no page, no wire, no root.
    ///
    /// Decided by: the claim's meaning and the reasons `approach` and `instance_root` give.
    #[test]
    fn a_page_that_cannot_be_asked_is_not_asked_and_says_why() {
        let lan = side(
            "lan",
            Stand::Client,
            Address::Static {
                address: "192.168.10.1".parse().expect("an address"),
                prefix: 24,
            },
            Internet::None,
        );
        let mut prober = standing(vec![lan]);
        prober.targets.insert(
            "lan".to_owned(),
            "192.168.10.1".parse().expect("an address"),
        );
        // Nothing is run where nothing is asked.
        let run = |argv: &[&str], _: std::time::Duration| -> Result<Ran, Unran> {
            Err(Unran::Unstarted(format!(
                "{argv:?} run where nothing is to be asked"
            )))
        };
        let asked = |url: &str, network: &str| {
            prober.browsed(
                (network, "lan"),
                url,
                &GET,
                (200, 5, &Held::Status),
                true,
                &run,
            )
        };
        let unasked = |why: &str| Answer::Unasked(format!("not asked: {why}"));
        assert_eq!(
            asked("ftp://wiki.lan/", "lan"),
            unasked("\"ftp://wiki.lan/\" is no page")
        );
        assert_eq!(
            asked("http://wiki.lan/", "dmz"),
            unasked("no wire is on dmz")
        );
        assert_eq!(
            asked("https://wiki.lan/", "lan"),
            unasked(
                "the prober has no root to trust a page over TLS by: the test was handed no \
                 root of the instance's CA: `atomos test` hands the one in the configuration's \
                 keys directory, and an image's with `--keys` (Q-198)"
            )
        );
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// A page curl could not ask for fails the claim with curl's own reason.
    ///
    /// The cases: curl said why, curl said nothing.
    ///
    /// Decided by: curl's `--show-error` line, which begins `curl:` (curl(1)), as
    /// [`answered`] reads it.
    #[test]
    fn a_page_curl_could_not_ask_for_fails_with_curl_s_reason() {
        let asked = "GET http://wiki.lan/ at 192.168.10.1 from lan";
        let never = None::<fn() -> Result<Ran, Unran>>;
        let unanswered = |complained: &str| {
            answered(
                Ok(Ran::stood_in(false, "", complained)),
                never,
                ("GET", asked),
                (200, &Held::Status),
                true,
            )
        };
        assert_eq!(
            unanswered(
                "\ncurl: (7) Failed to connect to wiki.lan port 80 after 0 ms: Could not \
                 connect to server\n"
            ),
            Answer::Failed(format!(
                "{asked} is not answered: curl: (7) Failed to connect to wiki.lan port 80 \
                 after 0 ms: Could not connect to server"
            ))
        );
        assert_eq!(
            unanswered(""),
            Answer::Failed(format!("{asked} is not answered: curl failed"))
        );
    }
}
