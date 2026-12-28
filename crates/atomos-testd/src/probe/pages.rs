// SPDX-License-Identifier: Apache-2.0

//! Pages asked of the machine as a browser there asks them: how curl is asked
//! for one, and what it printed of it.

use std::path::Path;
use std::time::Duration;

use atomos_cryptography::tls::GROUPS;
use serde_json::Value;

use super::{Prober, RUN};
use crate::answer::{Answer, output_within, shorten};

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
/// printed, and its status on a line of its own after it.
fn curl_asking<'a>(
    resolve: &'a str,
    limit: &'a str,
    roots: Option<&'a str>,
    url: &'a str,
    requested: &Requested<'a>,
) -> Vec<String> {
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
        "\\n%{http_code}",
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

/// What curl printed of a page, as the prober asks it to: the page, and its
/// status on a line of its own after it.
fn page_said(printed: &str) -> Option<(&str, u16)> {
    let (body, code) = printed.rsplit_once('\n')?;
    Some((body, code.trim().parse().ok()?))
}

/// Whether a node's value is `value` as a test writes it: a string by its
/// text, a number by its value -- `value` read as a JSON number, `1`, `1.0`
/// and `1e0` alike (RFC 9535's equality) -- and `true`, `false` and `null`
/// by those words. An array or an object is no value a test writes.
pub(super) fn is_value(node: &Value, value: &str) -> bool {
    match node {
        Value::String(text) => text == value,
        Value::Number(_) => serde_json::from_str::<Value>(value)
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
    let Some((body, code)) = page_said(printed) else {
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
                (true, true) | (false, false) => Answer::Ok,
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
    let document = match serde_json::from_str::<Value>(body) {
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
        (true, false, _) | (false, true, _) => Answer::Ok,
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
    /// is to be answered otherwise is a server saying so.
    pub(super) fn browsed(
        &self,
        (network, on): (&str, &str),
        url: &str,
        requested: &Requested<'_>,
        (status, seconds, held): (&str, &str, &Held<'_>),
        should: bool,
    ) -> Answer {
        let unasked = |why: String| Answer::Unasked(format!("not asked: {why}"));
        let (Some(page), Ok(status), Ok(seconds)) = (
            crate::page::Page::of(url),
            status.parse::<u16>(),
            seconds.parse::<u32>(),
        ) else {
            return unasked(format!(
                "{url:?}, {status:?} and {seconds:?} are no page, status and time"
            ));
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
        let ran = match output_within(&argv, Duration::from_secs(u64::from(seconds) + 10)) {
            Ok(ran) if ran.worked => ran,
            Ok(ran) => return unfetched(ran.code(), &ran.said, &asked),
            Err(why) => return why.into(),
        };
        judged(&ran.printed, (status, held), should, &asked)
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

/// Where the content of a page's request is written for curl to read:
/// one file, a claim being asked one at a time.
pub(super) fn body_file() -> std::path::PathBuf {
    Path::new(RUN).join("request-body")
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_testkit::listening::{self, Transport};
    use atomos_testkit::timeout::Timeout;
    use serde_json::json;

    use super::{Held, Requested, curl_asking, is_value, judged, page_said};
    use crate::answer::Answer;
    use crate::probe::tls::s_client_asking;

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
            judged(&format!("{body}\n{code}"), (200, &held), should, asked)
        };
        assert_eq!(at(Some("Shop"), true, (200, "<h1>Shop</h1>")), Answer::Ok);
        assert_eq!(at(None, false, (403, "no")), Answer::Ok);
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
            judged("\n204", (204, &Held::Status), true, "HEAD /x"),
            Answer::Ok
        );
    }

    #[test]
    fn what_curl_printed_is_the_page_and_its_status_after_it() {
        assert_eq!(
            page_said("<p>ok</p>\nsecond line\n200"),
            Some(("<p>ok</p>\nsecond line", 200))
        );
        assert_eq!(page_said("\n404"), Some(("", 404)));
        assert_eq!(page_said("no status"), None);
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
        assert_eq!(page_said(&there), Some(("a page of the operator's\n", 200)));
        assert_eq!(page_said(&missing).map(|(_, status)| status), Some(404));
        assert!(!nobody, "nothing answers where nothing listens");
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
            certified.map_or_else(Answer::from, |_| Answer::Ok),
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
        let answer = "{\"state\":\"ok\",\"items\":[{\"n\":1},{\"n\":2}]}\n200";
        assert_eq!(node(answer, "$.state", None, true), Answer::Ok);
        assert_eq!(node(answer, "$.state", Some("ok"), true), Answer::Ok);
        assert_eq!(
            node(answer, "$.items[*].n", Some("2"), true),
            Answer::Ok,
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
        assert_eq!(node(answer, "$.missing", None, false), Answer::Ok);
        assert_eq!(node(answer, "$.state", Some("down"), false), Answer::Ok);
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
                node("{}\n500", "$.x", None, should),
                Answer::Failed("PUT /x is answered with 500, not 200".to_owned())
            );
            assert!(matches!(
                node("<html>\n200", "$.x", None, should),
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
        use std::io::{BufRead as _, BufReader, Read as _, Write as _};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("curl connects");
            let mut reader = BufReader::new(stream.try_clone().expect("the stream"));
            let mut head = Vec::new();
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).expect("a line of the head");
                if line == "\r\n" || line.is_empty() {
                    break;
                }
                head.push(line.trim_end().to_owned());
            }
            let length: usize = head
                .iter()
                .find_map(|line| line.strip_prefix("Content-Length: "))
                .and_then(|length| length.parse().ok())
                .unwrap_or(0);
            let mut body = vec![0; length];
            reader.read_exact(&mut body).expect("the content");
            let answer = "{\"offset\":0.25}";
            write!(
                &stream,
                "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: \
                 {}\r\nConnection: close\r\n\r\n{answer}",
                answer.len()
            )
            .expect("the answer");
            (head, body)
        });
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
        let (head, body) = server.join().expect("the server");
        assert!(ran.worked, "{}", ran.said);
        assert_eq!(
            head.first().map(String::as_str),
            Some("PUT /calibration HTTP/1.1")
        );
        assert!(
            head.contains(&"Content-Type: application/json".to_owned()),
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
            Answer::Ok
        );
    }
}
