// SPDX-License-Identifier: Apache-2.0

//! Pages asked of the machine as a browser there asks them: how curl is asked
//! for one, and what it printed of it.

use std::time::Duration;

use atomos_cryptography::tls::GROUPS;

use super::Prober;
use crate::answer::{Answer, output_within, shorten};

/// How curl is asked for a page: its host at the address `resolve` says,
/// given `limit` seconds, trusting `roots` where it is over TLS and offering
/// the groups every client of atomos's offers (decision 0066), through
/// Debian's curl on OpenSSL -- the page printed, and its status on a line of
/// its own after it.
fn curl_asking<'a>(
    resolve: &'a str,
    limit: &'a str,
    roots: Option<&'a str>,
    url: &'a str,
) -> Vec<&'a str> {
    let mut argv = vec![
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
    ];
    if let Some(roots) = roots {
        argv.extend(["--cacert", roots]);
    }
    argv.push(url);
    argv
}

/// What curl printed of a page, as the prober asks it to: the page, and its
/// status on a line of its own after it.
fn page_said(printed: &str) -> Option<(&str, u16)> {
    let (body, code) = printed.rsplit_once('\n')?;
    Some((body, code.trim().parse().ok()?))
}

impl Prober {
    /// The page `url`, asked from `network` as a browser there asks it --
    /// its host at the machine's address on `on`, given `seconds` --
    /// answered with `status` and holding `contains`, or, where not
    /// `should`, answered otherwise. One that is not answered at all is
    /// neither: a page that is to be answered otherwise is a server saying
    /// so.
    pub(super) fn browsed(
        &self,
        (network, on): (&str, &str),
        url: &str,
        (status, seconds, contains): (&str, &str, Option<&str>),
        should: bool,
    ) -> Answer {
        let unasked = |why: String| Answer::Failed(format!("not asked: {why}"));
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
        let mut argv = vec!["ip", "netns", "exec", &from.namespace];
        argv.extend(curl_asking(&resolve, &limit, roots.as_deref(), url));
        let asked = format!("{url} at {address} from {network}");
        let ran = match output_within(&argv, Duration::from_secs(u64::from(seconds) + 10)) {
            Ok(ran) if ran.worked => ran,
            Ok(ran) => {
                return Answer::Failed(format!(
                    "{asked} is not answered: {}",
                    ran.said
                        .lines()
                        .find(|line| line.starts_with("curl:"))
                        .unwrap_or("curl failed")
                ));
            }
            Err(why) => return Answer::Failed(why),
        };
        let Some((body, code)) = page_said(&ran.printed) else {
            return Answer::Failed(format!("{asked}: curl said no status"));
        };
        judged(&asked, (status, contains, should), (code, body))
    }
}

/// The answer to whether the page `asked` -- where, from where -- is
/// answered with `status` and holds `contains`, as it `should` or should
/// not, its server having answered `code` and `body`: what was asked for and
/// what came beside why -- the status and the text, and the status and the
/// start of the body.
fn judged(
    asked: &str,
    (status, contains, should): (u16, Option<&str>, bool),
    (code, body): (u16, &str),
) -> Answer {
    let holds = contains.is_none_or(|text| body.contains(text));
    let held =
        |text: Option<&str>| text.map_or_else(String::new, |text| format!(", holding {text:?}"));
    let wanted = format!("{status}{}", held(contains));
    let found = format!("{code}, {:?}", shorten(body));
    match (should, code == status && holds) {
        (true, true) | (false, false) => Answer::Ok,
        (true, false) if code == status => Answer::compared(
            false,
            format!("{asked} is answered with {code}, and not{}", held(contains)),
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
            format!("{asked} is answered with {code}{}", held(contains)),
            format!("not {wanted}"),
            found,
        ),
    }
}

#[cfg(test)]
mod tests {
    use atomos_testkit::listening::{self, Transport};
    use atomos_testkit::timeout::Timeout;

    use super::{curl_asking, page_said};
    use crate::answer::Answer;
    use crate::probe::tls::s_client_asking;

    #[test]
    fn a_page_is_judged_by_its_status_and_text_either_way_with_both_values() {
        // Technique: partition -- each way a page may be meant and answered.
        // Oracle: docs/boot/testd.md's `http` row: held as asked, and both
        // the status and text asked for and what came said otherwise.
        let asked = "https://shop.example/ at 10.0.0.1 from lan";
        let at = |contains, should, (code, body)| {
            super::judged(asked, (200, contains, should), (code, body))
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
        );
        let curves = argv.iter().position(|word| *word == "--curves");
        assert_eq!(
            curves.and_then(|at| argv.get(at + 1)),
            Some(&atomos_cryptography::tls::GROUPS)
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
            let argv = curl_asking(&resolve, "5", None, &url);
            let out = atomos_testkit::run::command(argv[0])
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
        let paged = crate::answer::output_within(
            &curl_asking(&resolve, "1", None, &url),
            Timeout::Start.duration(),
        );
        assert!(
            paged.as_ref().is_ok_and(|ran| !ran.worked),
            "curl, given a second: {:?}",
            paged.map(|ran| ran.said)
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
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
        drop(silent);
    }
}
